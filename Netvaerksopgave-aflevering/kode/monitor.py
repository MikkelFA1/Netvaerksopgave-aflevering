import sys
import subprocess
from collections import Counter

pcap = sys.argv[1]

def tshark(*args):
    return subprocess.check_output(
        ["tshark", "-r", pcap,
         "-d", "tcp.port==8000,http", *args],
        text=True
    )

tcp = tshark("-Y", "tcp", "-T", "fields",
             "-e", "frame.number").splitlines()

print("TCP-pakker:", len(tcp))

if len(sys.argv) > 2 and sys.argv[2] == "count":
    sys.exit(0)

raw = tshark(
    "-T", "fields", "-E", "separator=|",
    "-E", "occurrence=f",
    "-e", "ip.src", "-e", "ip.dst",
    "-e", "tcp.srcport", "-e", "tcp.dstport",
    "-e", "udp.srcport", "-e", "udp.dstport",
    "-e", "_ws.col.Protocol", "-e", "frame.len"
)

ips = set()
ports = set()
protocols = Counter()
total_bytes = 0
packets = 0

for line in raw.splitlines():
    fields = line.split("|")
    if len(fields) != 8:
        continue
    src, dst, ts, td, us, ud, proto, size = fields
    ips.update(x for x in [src, dst] if x)
    ports.update("TCP:"+x for x in [ts, td] if x)
    ports.update("UDP:"+x for x in [us, ud] if x)
    protocols[proto] += 1
    total_bytes += int(size or 0)
    packets += 1

print("IP-adresser:", sorted(ips))
print("Observerede porte:", sorted(ports))
print("Pakker:", packets)
print("Bytes:", total_bytes)
print("Protokoller:", dict(protocols))

print("\nUkrypterede HTTP-forespørgsler:")
print(tshark(
    "-Y", "http.request", "-T", "fields",
    "-e", "http.request.method",
    "-e", "http.request.full_uri"
))

syn = tshark(
    "-Y", "tcp.flags.syn==1 && tcp.flags.ack==0",
    "-T", "fields", "-e", "ip.src"
).splitlines()

print("Mulige usædvanlige mønstre:")
alerts = {k:v for k,v in Counter(syn).items() if v > 20}
print(alerts or "Ingen over den valgte SYN-tærskel")
print("En indikator er ikke bevis for et angreb.")
