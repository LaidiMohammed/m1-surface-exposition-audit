#!/usr/bin/env bash
# Read-only inventory of the P7 lab target. Usage (inside p7-target): collect_state.sh <out_dir>
set -euo pipefail
OUT="${1:?output directory required}"
mkdir -p "$OUT"
date -u +%FT%TZ > "$OUT/collect_date.txt"
uname -a > "$OUT/system.txt"
cat /etc/os-release >> "$OUT/system.txt"
ss -tulpen 2>/dev/null | grep -v 'Failed to open cgroup2' | grep -v 'cgroup:unreachable' > "$OUT/listening_sockets.txt"
systemctl list-unit-files --state=enabled > "$OUT/enabled_services.txt" 2>/dev/null || true
ufw status verbose > "$OUT/ufw.txt" 2>&1 || true
sshd -T > "$OUT/sshd_effective.txt" 2>/dev/null || true
nginx -T > "$OUT/nginx_effective.txt" 2>/dev/null || true
apt list --upgradable 2>/dev/null > "$OUT/upgradable.txt" || true
dpkg-query -W -f='${binary:Package} ${Version}\n' openssh-server nginx redis-server lynis 2>/dev/null > "$OUT/versions.txt" || true
# Redact any potential secret value before evidence leaves the target
find "$OUT" -type f -exec sed -i -E 's/(password|requirepass|token|secret)([=: ]+)[^[:space:]]+/\1\2***REDACTED***/Ig' {} +
