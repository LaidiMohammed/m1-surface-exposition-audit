# Règles UFW appliquées sur `p7-target` (M3)

État T0 : `ufw status verbose` → `Status: inactive` (`evidence/T0/ufw.txt`).

Commandes appliquées (`ANALYST_IP=172.20.0.4`) :

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow from 172.20.0.4 to any port 22 proto tcp
ufw allow from 172.20.0.4 to any port 80 proto tcp
ufw enable
```

État T1 (`evidence/T1/ufw.txt`) :

```
Status: active
Default: deny (incoming), allow (outgoing), deny (routed)
22/tcp ALLOW IN 172.20.0.4
80/tcp ALLOW IN 172.20.0.4
```

**Effet mesuré** : depuis l'analyste, `6379/tcp` et `8080/tcp` passent de `open` (T0) à
`filtered` (T1). Le service Redis n'est pas arrêté globalement : il écoute désormais
uniquement sur `127.0.0.1` (M2) et est de plus filtré par UFW depuis le réseau `p7lab`.

**Retour arrière :** `ufw disable`. Précaution : conserver une session ouverte et vérifier
l'accès SSH depuis l'analyste avant d'activer le pare-feu.
