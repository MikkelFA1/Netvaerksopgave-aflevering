#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$(realpath "$0")")"
ROOT="$PWD"
TASK="${1:?Angiv opgavenummer}"
shift

OUT="$ROOT/resultater/$TASK"
mkdir -p "$OUT"

exec > >(tee "$OUT/output.txt") 2>&1

D=(sudo docker)
A="zealand-netlab-a"
B="zealand-netlab-b"
CAP=""

a() { "${D[@]}" exec "$A" "$@"; }
b() { "${D[@]}" exec "$B" "$@"; }

note() {
    tee "$OUT/forklaring.md"
}

start() {
    local mode="$1" port="$2"
    if ! b ss -ltnH "sport = :$port" | grep -q .; then
        "${D[@]}" exec -d "$B" \
            python3 -u /kode/server.py "$mode"
    fi
    for i in {1..10}; do
        if b ss -ltnH "sport = :$port" | grep -q .; then
            return
        fi
        sleep 1
    done
    echo "Serveren kunne ikke starte: $mode"
    return 1
}

capstart() {
    CAP="/tmp/netlab-$TASK.pcap"
    a rm -f "$CAP" /tmp/netlab-capture.pid
    "${D[@]}" exec -d "$A" sh -c \
        'echo $$ > /tmp/netlab-capture.pid
         exec tcpdump --immediate-mode -Z root -i eth0 -U -s 0 -w "$1" "$2"' \
        sh "$CAP" "$1"
    sleep 2
}

capstop() {
    sleep 3
    a sh -c 'kill -INT "$(cat /tmp/netlab-capture.pid)"' || true
    sleep 1
    "${D[@]}" cp "$A:$CAP" "$OUT/traffic.pcap"
    sudo chown "$(id -u):$(id -g)" "$OUT/traffic.pcap"
    CAP=""
}

trap 'if [[ -n "$CAP" ]]; then
    a sh -c '\''kill -INT "$(cat /tmp/netlab-capture.pid)"'\'' || true
fi' EXIT

geo_update() {
    if command -v location >/dev/null; then
        if ! location version >/dev/null 2>&1; then
            sudo timeout 180 location update || true
        fi
    fi
}

echo "=========================================="
echo "OPGAVE $TASK"
date -Is
echo "=========================================="

case "$TASK" in
1.1)
    for machine in "$A" "$B"; do
        echo "===== $machine ====="
        "${D[@]}" exec "$machine" ip addr
        "${D[@]}" exec "$machine" ip route
    done

    echo "===== Ping fra A til B ====="
    a ping -c 4 10.77.0.20
    a ip neigh
    b ip neigh

    note <<'EOF'
IP identificerer et netværksinterface på netværkslaget.
MAC identificerer et interface på det lokale link.
Subnettet /24 afgrænser det lokale IPv4-netværk.
En gateway videresender trafik til andre netværk.
ARP oversætter lokale IPv4-adresser til MAC-adresser.
Det interne Docker-netværk behøver ikke en ekstern gateway.

```mermaid
graph LR
A["Computer A: 10.77.0.10"] --- N["Docker bridge: 10.77.0.0/24"]
N --- B["Computer B: 10.77.0.20"]
```
EOF
    ;;

1.2)
    note <<'EOF'
| Protokol | Funktion | TCP/IP-lag | Port | Beskyttelse og svagheder |
|---|---|---|---|---|
| ARP | IPv4 til MAC | Link | Ingen | Ingen autentifikation; spoofing |
| IP | Adressering og routing | Internet | Ingen | Ingen indbygget kryptering eller autentifikation |
| ICMP | Fejl og diagnostik | Internet | Ingen | Ingen kryptografisk autentifikation |
| TCP | Pålidelig byte-strøm | Transport | Varierer | Checksum og sekvensnumre, ikke kryptografisk integritet |
| UDP | Datagrammer | Transport | Varierer | Checksum, ingen leveringsgaranti eller kryptografisk beskyttelse |
| DNS | Navneopslag | Applikation | UDP/TCP 53 | Almindelig DNS er ukrypteret; DNSSEC kan autentificere data |
| HTTP | Webkommunikation | Applikation | TCP 80 | Ukrypteret; kan aflæses og ændres |
| HTTPS | HTTP beskyttet af TLS | Applikation | 443 | Kryptering, integritet og normalt serverautentifikation |

HTTPS kan også anvende QUIC over UDP, eksempelvis HTTP/3.
DNS kan beskyttes med DoH eller DoT.
EOF
    ;;

1.3)
    start http 8000
    a curl -v http://10.77.0.20:8000/
    b ss -tuln
    echo "Åbn i VM-browser: http://10.77.0.20:8000/"
    note <<'EOF'
Klienten initierer forespørgslen.
Serveren lytter på port 8000 og leverer HTTP-svaret.
EOF
    ;;

1.4)
    start http 8000
    a python3 /kode/http_client.py
    cat kode/http_client.py

    note <<'EOF'
urlopen etablerer HTTP-forbindelsen.
url er en str.
response er et HTTP-response-objekt.
read() returnerer bytes.
status er int, og len() returnerer int.
perf_counter måler forløbet tid som float.
result er en dictionary med de målte oplysninger.
EOF
    ;;

1.5)
    start http 8000
    capstart "icmp or tcp port 8000"
    a ping -c 2 10.77.0.20
    a curl -sS http://10.77.0.20:8000/
    capstop

    python3 kode/monitor.py "$OUT/traffic.pcap" count

    echo "ICMP:"
    tshark -r "$OUT/traffic.pcap" -Y icmp

    echo "TCP handshake:"
    tshark -r "$OUT/traffic.pcap" \
        -Y 'tcp.flags.syn == 1'

    echo "HTTP:"
    tshark -r "$OUT/traffic.pcap" \
        -d tcp.port==8000,http -Y http

    echo "Wireshark-fil: $OUT/traffic.pcap"
    note <<'EOF'
HTTP-indhold, adresser, porte og timing kan observeres.
TCP-forbindelsen begynder med SYN, SYN-ACK og ACK.
Wireshark-filtre: icmp, tcp.port == 8000, http.
EOF
    ;;

1.6)
    start tcp 9000
    capstart "tcp port 9000"
    a python3 /kode/tcp_client.py
    capstop
    b ss -tuln

    note <<'EOF'
TCP-applikationen anvender newline som beskedafgrænsning,
timeout, UTF-8-validering og maksimal beskedlængde.
Serveren returnerer teksten med store bogstaver.
Ugyldige beskeder afvises.
EOF
    ;;

1.7)
    start http 8000
    start tls 8443

    capstart "tcp port 8000 or tcp port 8443"

    echo "HTTP:"
    a curl -v http://10.77.0.20:8000/

    echo "HTTPS med validering:"
    a curl -v --cacert /public/server.crt \
        https://10.77.0.20:8443/

    echo "HTTPS uden testcertifikat som tillidsanker:"
    if a curl -sS https://10.77.0.20:8443/; then
        echo "Certifikatet er allerede betroet."
    else
        echo "Forventet: Ukendt certifikat afvises."
    fi

    capstop
    openssl x509 -in public/server.crt \
        -noout -subject -dates -ext subjectAltName

    note <<'EOF'
TLS beskytter indholdets fortrolighed og integritet
og autentificerer serveren ved korrekt certifikatvalidering.
IP-adresser, porte, pakkestørrelser og timing kan stadig ses.
TLS beskytter ikke mod kompromitterede endpoints.
Det lokale selvsignerede certifikat betros eksplicit.
EOF
    ;;

1.8)
    if [[ ! -f resultater/1.5/traffic.pcap ]]; then
        bash run.sh 1.5
    fi

    python3 kode/monitor.py resultater/1.5/traffic.pcap

    start http 8000
    capstart "tcp port 8000"
    a ping -c 2 10.77.0.20
    a curl -sS http://10.77.0.20:8000/
    capstop

    echo "Analyse med capture-filter:"
    python3 kode/monitor.py "$OUT/traffic.pcap"

    echo "Filstørrelser:"
    wc -c resultater/1.5/traffic.pcap "$OUT/traffic.pcap"

    note <<'EOF'
Capture-filtre reducerer trafik, der gemmes og behandles.
Usædvanlige mønstre er indikatorer, ikke angrebsbeviser.
EOF
    ;;

2.1)
    note <<'EOF'
```mermaid
graph LR
G["Gamer"] --> R["Hjemmerouter"]
R --> I["Internetudbyder"]
I --> D["DNS"]
I --> W["World of Warcraft"]
I --> T["Twitch ingest/CDN"]
I --> C["Voice/chat-server"]
T --> U["50 deltagere"]
C <--> U
```

Dokumenteret: Twitch anvender RTMP til video-ingest.
Kilde: https://dev.twitch.tv/docs/video-broadcast/

Antagelser:
Spilkommunikation kan anvende TCP eller UDP.
Voice kan anvende UDP-baserede realtidsprotokoller.
Chat kan anvende WebSocket over TLS.
DNS anvendes til navneopslag.
De konkrete protokoller afhænger af tjenesten.
EOF
    ;;

2.2)
    python3 - <<'PY'
seconds = 4 * 3600
for bitrate in (3, 6):
    gb = bitrate * 1000000 * seconds / 8 / 1000000000
    print(f"{bitrate} Mbit/s i 4 timer: {gb:.2f} GB")
    print(f"50 seere: {gb*50:.2f} GB")

print("Voice pr. aktiv strøm: 64 kbit/s")
print("Gaming: 200 kbit/s")
print("Chat for 50 deltagere: 250 kbit/s")
print("Videodata eksklusive protokol-overhead.")
PY
    note <<'EOF'
Upload ved 6 Mbit/s: 10,8 GB.
Download for 50 seere: 540 GB.
3 Mbit/s halverer videodatamængden.
Streameren uploader normalt én videostrøm til platformen,
som derefter distribuerer kopier til seerne.
Opløsning, codec og bitrate påvirker kvalitet og ressourceforbrug.
EOF
    ;;

2.3)
    python3 kode/participants.py basic "$OUT"
    note <<'EOF'
int anvendes til ID og beskeder, float til svartid,
str til brugernavn og bool til online-status.
list indeholder deltagerne, dict beskriver hver deltager,
og set indeholder unikke brugernavne.
Data er syntetiske og reproducerbare.
EOF
    ;;

2.4)
    python3 kode/participants.py sql "$OUT" "${1:-100}"
    note <<'EOF'
SQLite gemmer de 50 deltagere.
Parameteriserede forespørgsler adskiller SQL-kode fra data
og reducerer risikoen for SQL-injection.
EOF
    ;;

2.5)
    if ! b ss -ltnH "sport = :5201" | grep -q .; then
        b iperf3 -s -D
        sleep 1
    fi

    echo "===== TCP ====="
    a iperf3 -c 10.77.0.20 -t 5 |
        tee "$OUT/tcp.txt"

    echo "===== UDP ====="
    a iperf3 -c 10.77.0.20 -u -b 5M -t 5 |
        tee "$OUT/udp.txt"

    note <<'EOF'
TCP prioriterer pålidelig levering og rækkefølge.
UDP garanterer ikke levering eller rækkefølge.
UDP-testen viser også jitter og pakketab.
Voice og gaming er følsomme over for forsinkelser.
Chat prioriterer typisk pålidelighed.
Resultaterne måler et virtuelt Docker-netværk,
ikke en fysisk netværksforbindelse.
EOF
    ;;

2.7)
    start stream 8080

    echo "Tester lokal MJPEG-videostream:"
    rc=0
    a curl -sS --max-time 5 \
        -D /tmp/stream-headers.txt \
        -o /tmp/stream.mjpeg \
        http://10.77.0.20:8080/ || rc=$?

    [[ "$rc" == 0 || "$rc" == 28 ]] || exit "$rc"

    a cat /tmp/stream-headers.txt
    a wc -c /tmp/stream.mjpeg

    "${D[@]}" cp "$A:/tmp/stream.mjpeg" "$OUT/stream.mjpeg"

    echo "Åbn VM-browser: http://10.77.0.20:8080/"

    note <<'EOF'
Alternativ arkitektur:
OBS -> Owncast -> Seere
Mumble -> Voice
Matrix -> Chat

Owncast kan selvhostes som central streamingserver.
Matrix understøtter decentraliseret federation.
P2P kan reducere serverbelastning, men øge klienternes upload.
TLS og autentifikation skal konfigureres i produktion.
Selvhosting giver større kontrol, men kræver drift,
båndbredde, CPU og eventuelt lagring.

Prototypen demonstrerer lokal videodistribution
med syntetiske MJPEG-billeder via HTTP.
Den er ikke en fuld Owncast- eller OBS-installation.
EOF
    ;;

3.1)
    for domain in www.ukrudt.net www.bt.dk www.zealand.dk \
                  www.dr.dk www.wikipedia.org; do
        echo "===== $domain ====="
        for type in A AAAA CNAME; do
            dig +time=3 +tries=1 "$domain" "$type"
        done
        nslookup -timeout=3 -retry=1 "$domain" || true
        curl -I --max-time 10 "https://$domain" || true
    done

    note <<'EOF'
A angiver IPv4, AAAA angiver IPv6, og CNAME er et alias.
Flere IP-adresser kan skyldes redundans, CDN og load balancing.
EOF
    ;;

3.2)
    geo_update
    python3 kode/hosting.py geo "$OUT"
    ;;

3.3)
    for domain in www.ukrudt.net www.bt.dk www.zealand.dk \
                  www.dr.dk www.wikipedia.org; do
        echo "===== $domain ====="
        timeout 25 traceroute -n -q 1 -w 1 -m 15 "$domain" || true
    done

    note <<'EOF'
En router videresender pakker mellem netværk.
Et hop er et trin på netværksruten.
Et AS er et netværk eller en samling netværk
under en fælles routingadministration.
Stjerner kan skyldes filtrering eller manglende svar.
Traceroute beviser ikke en servers fysiske placering.
EOF
    ;;

3.4)
    note <<'EOF'
CDN: Distribuerer indhold via geografisk spredte endpoints.
Reverse proxy: Modtager forespørgsler foran origin-serveren.
Anycast: Samme IP annonceres fra flere netværkslokationer.
Load balancing: Fordeler belastning mellem flere endpoints.
IP-geolocation: Estimerer en IP-adresses geografiske placering.

IP-registrering, fysisk serverplacering, virksomhedens
juridiske hjemsted og datalagring er forskellige forhold.
En offentlig webserver kan befinde sig i et andet land
end virksomhedens databaser og backups.
EOF
    ;;

3.5)
    geo_update
    python3 kode/hosting.py inspect "$OUT"
    ;;

3.6)
    geo_update
    python3 kode/hosting.py confidence "$OUT"
    note <<'EOF'
Relativt høj sikkerhed: Mindst to kilder er enige.
Begrænset sikkerhed: Kun én kilde har et resultat.
Modstridende observationer: Kilderne er uenige.
Ukendt: Ingen anvendelige observationer.

Klassifikationen gælder geolocation-estimatet,
ikke fysisk serverplacering eller juridisk suverænitet.
Databaser kan anvende fælles underliggende datakilder.
EOF
    ;;

3.7)
    geo_update
    python3 kode/hosting.py sovereignty "$OUT"

    note <<'EOF'
Indikatorsystemet adskiller observerede fakta,
antagelser og ukendte forhold.

Juridisk hjemsted og datalagring kræver dokumentation
fra virksomheden, kontrakter eller leverandører.
Offentlige RIPE Atlas-målinger kan sammenligne
observationer fra forskellige geografiske probes,
hvis relevante målinger eksisterer.

Eksterne hostnames i HTML er indikationer på
afhængigheder, men ikke nødvendigvis separate virksomheder.

Lokal hosting er ikke automatisk mere bæredygtig.
Energikilder, køling, serverudnyttelse og CDN-caching
påvirker det samlede ressourceforbrug.
EOF
    ;;

*)
    echo "Ukendt opgavenummer: $TASK"
    exit 1
    ;;
esac

echo
echo "OPGAVE $TASK FÆRDIG"
echo "Resultater: $OUT"
echo "Tag screenshot af relevante resultater."
