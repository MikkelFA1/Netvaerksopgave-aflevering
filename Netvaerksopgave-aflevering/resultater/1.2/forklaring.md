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
