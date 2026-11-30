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
