# Démonstration — Projet 7 (5 à 8 min, chronométrée)

| Temps | Étape | Commande / fichier attendu |
|---:|---|---|
| 0–1 min | Périmètre et RoE | `docs/ROE.md`, `topology/topologie.md` ; `docker-compose.yml` (`internal: true`, 0 port publié) |
| 1–2 min | État T0 | `evidence/T0/nmap_tcp.nmap` (4 ports), `evidence/T0/lynis-report.dat` (55), `results/surface_before.csv` |
| 2–4 min | Durcissement en direct | Une mesure réversible : M5 (`curl -I` avant/après `server_tokens off`) ou M9 (`sshd -T` : `LoginGraceTime 30`) ; `results/mesures_durcissement.csv` |
| 4–6 min | Résultats T1 et disponibilité | `evidence/T1/nmap_tcp.nmap` (2 ports), `evidence/T1-disponibilite/http_status.txt` (10 × 200), `ssh_key_login.txt` (`exit_code=0`), `results/comparaison.csv`, `docs/figures/*.svg` |
| 6–7 min | Tableau de bord | `python src/compare_exports.py --before results/surface_before.csv --after results/surface_after.csv --out results/comparaison.csv` puis `streamlit run dashboard/app.py --server.address 127.0.0.1` |
| 7–8 min | Limites et rigueur | M6/M7 non appliqués (`verifie=non`), `filtered` ≠ arrêt du service, biais `--top-ports 1000` corrigé, CVE par version/configuration sans exploitation |

## Questions probables et réponses attendues

1. **Pourquoi Nmap dit `filtered` et pas `closed` ?** UFW en T1 bloque la réponse sans RST ;
   le service peut rester en écoute sur une autre interface (Redis sur `127.0.0.1`).
   Preuves : `evidence/T0/nmap_tcp.nmap` L4 (`8364 closed`), `evidence/T1/nmap_tcp.nmap` L4
   (`8366 filtered`), `evidence/T1/ufw.txt`, `evidence/T1/listening_sockets.txt`.
2. **Pourquoi `--top-ports 10000` ?** `--top-ports 1000` omettait Redis (6379) : biais
   d'échantillonnage documenté (rapport §4 étape 3, §6 limite 3). Paramètres identiques T0/T1,
   confirmés par `evidence/T1-repetition/`.
3. **Pourquoi aucune CVE n'est-elle exploitée ?** Le périmètre P7 est la réduction de surface :
   on établit version → configuration → applicabilité (`docs/cve_table.csv`), sans PoC.
   Pour CVE-2024-6387, le correctif Ubuntu rétroporté est vérifié dans le changelog du paquet
   et M4/M9 réduisent la fenêtre `LoginGraceTime`.
4. **Pourquoi le gain Lynis est-il petit (55 → 58) ?** Le conteneur non privilégié interdit
   sysctl (M6) et auditd (M7), tracés `verifie=non` ; le gain réel porte sur la surface réseau
   (4 → 2 ports) et la disponibilité est préservée (10 × HTTP 200, clé SSH OK). Les deux modes
   Lynis (`--quick` et complet) concordent sur 55 → 58.
