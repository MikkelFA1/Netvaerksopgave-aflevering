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
