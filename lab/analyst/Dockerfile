FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap iputils-ping curl python3 openssh-client iproute2 \
 && rm -rf /var/lib/apt/lists/*
