#!/usr/bin/env bash
# Start the intentional lab services for the P7 exposure-surface audit.
set -euo pipefail

# Synthetic lab password supplied at runtime from .env (never stored in the image or repo)
if [ -n "${P7_LAB_PASSWORD:-}" ]; then
    echo "labadmin:${P7_LAB_PASSWORD}" | chpasswd
fi

service ssh start || true
service nginx start || true
service redis-server start || true
service avahi-daemon start || true
service auditd start || true

# Residual unnecessary service (port 8080) present in T0, removed by hardening M1
python3 -m http.server 8080 --bind 0.0.0.0 --directory /var/www/html >/var/log/p7-residual.log 2>&1 &

echo "[p7-target] T0 services ready"
tail -f /dev/null
