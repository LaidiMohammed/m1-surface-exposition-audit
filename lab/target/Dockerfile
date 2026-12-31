FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

# M8: packages are upgraded at image build time (the runtime network is internal only).
RUN apt-get update && apt-get -y full-upgrade \
 && apt-get install -y --no-install-recommends \
    openssh-server nginx redis-server avahi-daemon ufw lynis auditd \
    iproute2 procps curl ca-certificates jq python3 \
 && rm -rf /var/lib/apt/lists/*

# T0 : configuration volontairement perfectible (surface d'exposition à auditer)
RUN mkdir -p /run/sshd /var/www/html && \
    printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' \
      > /etc/ssh/sshd_config.d/99-p7-weak.conf && \
    sed -i 's/^bind .*/bind 0.0.0.0/' /etc/redis/redis.conf && \
    sed -i 's/^protected-mode .*/protected-mode no/' /etc/redis/redis.conf && \
    printf 'server_tokens on;\n' > /etc/nginx/conf.d/p7.conf && \
    echo 'p7-residual-service' > /var/www/html/index.html && \
    useradd -m -s /bin/bash labadmin

COPY entrypoint.sh /usr/local/bin/p7-entrypoint.sh
RUN chmod +x /usr/local/bin/p7-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/p7-entrypoint.sh"]
