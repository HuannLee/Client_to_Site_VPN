FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -y && \
    apt-get install -y openvpn easy-rsa iptables tcpdump openssl iproute2 && \
    rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 1194/udp
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
