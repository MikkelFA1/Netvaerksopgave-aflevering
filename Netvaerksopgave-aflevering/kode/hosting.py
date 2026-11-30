import sys
import csv
import gzip
import json
import socket
import ssl
import sqlite3
import subprocess
import ipaddress
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from functools import lru_cache
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from urllib.parse import urlencode, urljoin, urlparse
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "cache"
OUT = Path(sys.argv[2])
MODE = sys.argv[1]

DOMAINS = [
    "www.ukrudt.net", "www.bt.dk", "www.zealand.dk",
    "www.dr.dk", "www.wikipedia.org"
]

def fetch(url, limit=4000000):
    req = Request(url, headers={"User-Agent": "ZealandNetworkLab/1.0"})
    with urlopen(req, timeout=10) as r:
        return r.read(limit)

def api(url):
    try:
        return json.loads(fetch(url))
    except Exception as e:
        print("API-fejl:", url, str(e), flush=True)
        return {}

@lru_cache(maxsize=256)
def ripe(endpoint, resource):
    url = ("https://stat.ripe.net/data/" + endpoint +
           "/data.json?" + urlencode({"resource": resource}))
    return api(url).get("data", {})

def cmd(*args):
    try:
        p = subprocess.run(
            args, capture_output=True, text=True, timeout=15
        )
        return (p.stdout + p.stderr).strip()
    except Exception as e:
        return "FEJL: " + str(e)

def resolve(domain):
    try:
        return sorted({
            x[4][0] for x in socket.getaddrinfo(domain, 443)
        })
    except OSError as e:
        print("DNS-fejl:", domain, e)
        return []

def country_codes(value):
    result = set()
    if isinstance(value, dict):
        for k, v in value.items():
            if k in ("country", "country_code", "countryCode"):
                if isinstance(v, str) and re.fullmatch(
                    r"[A-Z]{2}", v
                ):
                    result.add(v)
            elif isinstance(v, (dict, list)):
                result.update(country_codes(v))
    elif isinstance(value, list):
        for item in value:
            result.update(country_codes(item))
    return result

def dbip_lookup(ips):
    now = datetime.now()
    months = [
        now.strftime("%Y-%m"),
        (now.replace(day=1)-timedelta(days=1)).strftime("%Y-%m")
    ]
    for month in months:
        name = f"dbip-country-lite-{month}.csv.gz"
        path = CACHE / name
        try:
            if not path.exists():
                url = "https://download.db-ip.com/free/" + name
                print("Henter DB-IP Lite:", month, flush=True)
                with urlopen(url, timeout=25) as response:
                    data = response.read(50000000)
                tmp = path.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(path)

            wanted = {ip: ipaddress.ip_address(ip) for ip in ips}
            found = {}

            with gzip.open(path, "rt", encoding="utf-8") as f:
                for row in csv.reader(f):
                    if len(row) != 3:
                        continue
                    start, end, country = row
                    a = ipaddress.ip_address(start)
                    b = ipaddress.ip_address(end)
                    for ip, obj in wanted.items():
                        if obj.version == a.version and a <= obj <= b:
                            found[ip] = country

            print("DB-IP Lite database:", month)
            print("IP Geolocation by https://db-ip.com")
            return found

        except Exception as e:
            print("DB-IP fejl:", e)

    return {}

def web_status(domain, scheme):
    url = scheme + "://" + domain
    start = time.perf_counter()
    try:
        req = Request(
            url, method="HEAD",
            headers={"User-Agent": "ZealandNetworkLab/1.0"}
        )
        with urlopen(req, timeout=8) as r:
            return {
                "status": r.status,
                "final_url": r.geturl(),
                "ms": round((time.perf_counter()-start)*1000, 2),
                "headers": dict(r.headers),
                "tls_validated": r.geturl().startswith("https://")
            }
    except HTTPError as e:
        return {
            "status": e.code,
            "final_url": e.geturl(),
            "ms": round((time.perf_counter()-start)*1000, 2),
            "headers": dict(e.headers),
            "tls_validated": e.geturl().startswith("https://")
        }
    except Exception as e:
        return {
            "status": None, "error": str(e),
            "tls_validated": None
        }

def classify(values):
    groups = [set(v) for v in values if v]
    if not groups:
        return "Ukendt"
    if any(len(v) > 1 for v in groups):
        return "Modstridende observationer"
    if len(set.union(*groups)) > 1:
        return "Modstridende observationer"
    if len(groups) >= 2:
        return "Relativt høj sikkerhed"
    return "Begrænset sikkerhed"

def collect():
    resolved = {d: resolve(d) for d in DOMAINS}
    ips = sorted({i for v in resolved.values() for i in v})
    dbip = dbip_lookup(ips)
    observations = []

    for domain, addresses in resolved.items():
        print("\nDomæne:", domain, flush=True)
        http = web_status(domain, "http")
        https = web_status(domain, "https")

        if not addresses:
            print("Ingen DNS-adresser fundet")
            observations.append({
                "domain": domain, "ip": None,
                "http": http, "https": https,
                "classification": "Ukendt"
            })

        for ip in addresses:
            info = ripe("network-info", ip)
            asns = info.get("asns", [])
            operators = [
                ripe("as-overview", str(a)).get("holder", "Ukendt")
                for a in asns
            ]

            geo = ripe("maxmind-geo-lite", ip)
            ripe_cc = sorted(country_codes(geo))

            reverse = ipaddress.ip_address(ip).reverse_pointer
            reverse = reverse.replace(".in-addr.arpa", "").replace(".ip6.arpa", "")
            loc = "Country: " + cmd("dig", "+short", "+time=3", "+tries=1", "TXT", reverse + ".cc.location.ipfire.org").replace('"', '')
            match = re.search(
                r"Country(?:\s+Code)?\s*:\s*([A-Z]{2})\b",
                loc, re.I
            )
            fire_cc = match.group(1).upper() if match else None
            db_cc = dbip.get(ip)

            classification = classify([
                ripe_cc,
                [fire_cc] if fire_cc else [],
                [db_cc] if db_cc else []
            ])

            row = {
                "domain": domain, "ip": ip,
                "version": ipaddress.ip_address(ip).version,
                "asns": asns, "operators": operators,
                "prefix": info.get("prefix"),
                "ripe": ripe_cc, "ipfire": fire_cc,
                "dbip": db_cc,
                "ipfire_raw": loc,
                "http": http, "https": https,
                "classification": classification,
                "observed_utc": datetime.now(timezone.utc).isoformat()
            }
            observations.append(row)
            print(ip, "| ASN:", asns,
                  "| RIPE:", ripe_cc,
                  "| IPFire:", fire_cc,
                  "| DB-IP:", db_cc,
                  "|", classification, flush=True)
            print("HTTP:", http.get("status"),
                  "HTTPS:", https.get("status"),
                  "TLS:", https.get("tls_validated"))

    (CACHE / "hosting.json").write_text(
        json.dumps(observations, indent=2, ensure_ascii=False)
    )
    return observations

def save(rows):
    (OUT / "hosting.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False)
    )

    with sqlite3.connect(OUT / "hosting.db") as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS observations (
                domain TEXT, ip TEXT, asn TEXT, operator TEXT,
                ripe TEXT, ipfire TEXT, dbip TEXT,
                http_status INTEGER, https_status INTEGER,
                tls_validated INTEGER, response_ms REAL,
                classification TEXT
            )
        """)
        db.execute("DELETE FROM observations")

        for r in rows:
            db.execute(
                "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    r["domain"], r.get("ip"),
                    str(r.get("asns")), str(r.get("operators")),
                    str(r.get("ripe")), r.get("ipfire"), r.get("dbip"),
                    r["http"].get("status"), r["https"].get("status"),
                    r["https"].get("tls_validated"),
                    r["https"].get("ms"), r["classification"]
                )
            )

    with (OUT / "hosting.csv").open("w") as f:
        w = csv.writer(f)
        w.writerow([
            "Domain", "IP", "ASN", "Operator", "RIPE",
            "IPFire", "DB-IP", "HTTPS", "TLS", "ms", "Confidence"
        ])

        for r in rows:
            w.writerow([
                r["domain"], r.get("ip"), r.get("asns"),
                r.get("operators"), r.get("ripe"),
                r.get("ipfire"), r.get("dbip"),
                r["https"].get("status"),
                r["https"].get("tls_validated"),
                r["https"].get("ms"), r["classification"]
            ])

class ExternalResources(HTMLParser):
    def __init__(self, base):
        super().__init__()
        self.base = base
        self.hosts = set()

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "link", "img", "iframe"):
            return
        for key, value in attrs:
            if key in ("src", "href") and value:
                host = urlparse(urljoin(self.base, value)).hostname
                if host and host != urlparse(self.base).hostname:
                    self.hosts.add(host)

def atlas(ip):
    url = ("https://atlas.ripe.net/api/v2/measurements/?" +
           urlencode({
               "target_ip": ip, "is_public": "true",
               "type": "ping", "page_size": 5
           }))
    candidates = api(url).get("results", [])

    for m in candidates[:3]:
        mid = m.get("id")
        latest = api(
            f"https://atlas.ripe.net/api/v2/measurements/{mid}/latest/"
        )
        if not isinstance(latest, list):
            continue

        points = []
        seen = set()

        for result in latest:
            if not isinstance(result, dict):
                continue
            pid = result.get("prb_id")
            if not pid or pid in seen:
                continue
            seen.add(pid)
            probe = api(
                f"https://atlas.ripe.net/api/v2/probes/{pid}/"
            )
            points.append({
                "probe": pid,
                "country": probe.get("country_code"),
                "rtt_ms": result.get("avg"),
                "destination": result.get("dst_addr"),
                "timestamp": result.get("timestamp")
            })
            if len(points) >= 8:
                break

        if points:
            return {"measurement": mid, "points": points}

    return {"status": "Ingen anvendelige offentlige målinger fundet"}

if MODE in ("geo", "inspect"):
    rows = collect()
else:
    cached = CACHE / "hosting.json"
    rows = json.loads(cached.read_text()) if cached.exists() else collect()
    print("Genbruger tidligere hostingobservationer.")

save(rows)

if MODE == "confidence":
    for r in rows:
        print(r["domain"], r.get("ip"), r["classification"])
    print("Enighed mellem databaser beviser ikke fysisk lokation.")
    print("Anbefaling: Sammenhold DNS, routing, flere geokilder")
    print("og verificer leverandørens datalagring separat.")

if MODE == "sovereignty":
    results = []

    for domain in DOMAINS:
        domain_rows = [r for r in rows if r["domain"] == domain]
        cname = cmd("dig", "+short", domain, "CNAME")
        apex = domain.removeprefix("www.")
        ns = cmd("dig", "+short", apex, "NS")

        hosts = []
        resource_error = None
        try:
            parser = ExternalResources("https://" + domain)
            parser.feed(fetch(
                "https://" + domain, 1500000
            ).decode(errors="replace"))
            hosts = sorted(parser.hosts)
        except Exception as e:
            resource_error = str(e)

        cdn_keywords = (
            "cloudflare", "akamai", "fastly",
            "cloudfront", "azureedge"
        )
        evidence = (
            cname + " " + str(domain_rows)
        ).lower()

        ips = [r["ip"] for r in domain_rows if r.get("ip")]

        result = {
            "domain": domain,
            "observerede_fakta": {
                "endpoints": ips,
                "dns_cname": cname,
                "nameservers": ns,
                "eksterne_hostnames_i_html": hosts,
                "html_fejl": resource_error,
                "routing_og_geolocation": domain_rows
            },
            "antagelser": {
                "cdn_indikationer": [
                    x for x in cdn_keywords if x in evidence
                ]
            },
            "ukendt": {
                "juridisk_hjemsted": "Kræver dokumentation",
                "fysisk_origin_server": "Ikke fastslået",
                "datalagring": "Kræver kontrakt eller leverandørdokumentation"
            },
            "ripe_atlas": atlas(ips[0]) if ips else {
                "status": "Ingen IP-adresse"
            }
        }

        results.append(result)
        print(json.dumps(result, indent=2, ensure_ascii=False))

    (OUT / "sovereignty.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False)
    )
    print("Ingen samlet suverænitetsscore: Ukendte forhold")
    print("må ikke præsenteres som verificerede fakta.")
