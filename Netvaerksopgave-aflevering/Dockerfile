FROM debian:bookworm-slim
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
    python3 python3-pil curl iproute2 iputils-ping \
    tcpdump iperf3 openssl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
