# Cartographie MITRE ATT&CK — lecture strictement défensive

> Identifiants à confirmer sur https://attack.mitre.org (consulté le 31/12/2026).
> Aucune procédure d'attaque n'est décrite ni exécutée : chaque technique est associée
> à la **défense** qui réduit la surface correspondante.

| Surface exposée | Technique ATT&CK (défensive) | Défense appliquée | Mesure | Preuve T1 |
|---|---|---|---|---|
| Ports/services inutiles (8080, 6379, paquet avahi) | **T1046** Network Service Discovery | Ports inutiles supprimés ou liés au loopback ; UFW deny par défaut | M1, M2, M3, M10 | `evidence/T1/nmap_tcp.nmap`, `evidence/T1/ufw.txt` |
| SSH par mot de passe / root | **T1110** Brute Force | Clé ed25519 seule, `PermitRootLogin no`, `MaxAuthTries 3`, `LoginGraceTime 30` | M4, M9 | `evidence/T1/sshd_effective.txt` |
| Stockage sans authentification (Redis T0) | **T1078** Valid Accounts / configuration faible | `bind 127.0.0.1`, `protected-mode yes`, filtrage UFW | M2, M3 | `evidence/T1/listening_sockets.txt`, `evidence/T1/ufw.txt` |
| Version nginx révélée | **T1592** Gather Victim Host Information | `server_tokens off`, en-têtes de sécurité | M5 | `evidence/T1/nginx_effective.txt`, `curl -I` |
| Service HTTP exposé (abus de requêtes) | **T1190** Exploit Public-Facing Application (risque, **non testé**) | Limitation de débit `limit_req` + en-têtes CSP/X-Frame-Options | M5, M11 | `config/target/nginx_limits.after` |
| Paquets vieillissants / correctifs | **T1190** / gestion des correctifs | Mise à jour complète des paquets à la construction de l'image (M8) | M8 | `evidence/T1/versions.txt`, `docs/cve_table.csv` |
| Droits sur clés hôte SSH | **T1552** Unsecured Credentials (prévention) | `chmod 600` sur les clés privées hôte, `644` sur `sshd_config` | M12 | `results/mesures_durcissement.csv` |
