#!/usr/bin/env bash
# Reference hardening sequence for the P7 lab (NOT executed automatically).
# Each step requires confirmation; capture a snapshot/backup before each change.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANALYST_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' p7-analyst)"

apply() {
    echo "--- $1 ---"
    read -r -p "Appliquer ? [o/N] " ans
    [ "$ans" = "o" ] || { echo "ignoré"; return; }
    shift
    "$@"
    echo "Vérifier le service après application avant de continuer."
}

apply "M1 : arrêt du service résiduel 8080" \
    docker exec p7-target bash -c "pkill -f 'http.server 8080' || true; sed -i '/http.server 8080/d' /usr/local/bin/p7-entrypoint.sh"

apply "M2 : Redis loopback + protected-mode" \
    docker exec p7-target bash -c "sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf; sed -i 's/^protected-mode .*/protected-mode yes/' /etc/redis/redis.conf; pkill -x redis-server || true; redis-server /etc/redis/redis.conf"

apply "M3 : UFW deny incoming + analyste" \
    docker exec p7-target bash -c "ufw default deny incoming; ufw default allow outgoing; ufw allow from $ANALYST_IP to any port 22 proto tcp; ufw allow from $ANALYST_IP to any port 80 proto tcp; ufw enable"

echo "M4 : déployer la clé publique de l'analyste avant de désactiver le mot de passe SSH."
echo "M5 : copier config/target/nginx_p7.conf.after vers /etc/nginx/conf.d/p7.conf puis nginx -t && service nginx reload."
echo "M6 et M7 : limites du conteneur documentées dans results/mesures_durcissement.csv."
