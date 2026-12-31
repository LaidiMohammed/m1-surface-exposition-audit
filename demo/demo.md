# Démonstration — Projet 7 (5 à 8 min)

1. **Périmètre et topologie (1 min)** : montrer `docs/ROE.md` et
   `topology/topologie.md` (réseau `p7lab` `internal: true`, aucune adresse publique,
   aucun port publié sur l'hôte).
2. **État T0 (2 min)** : `evidence/T0/nmap_tcp.nmap` (4 ports : 22, 80, 6379, 8080),
   `evidence/T0/lynis-report.dat` (`hardening_index=55`, 2 warnings) et
   `results/surface_before.csv`.
3. **Durcissement en direct (2 min)** : appliquer une mesure réversible et la vérifier,
   par exemple M5 (`server_tokens off` + en-têtes) avec `curl -I` avant/après, ou
   afficher `ufw status verbose` et `redis-cli CONFIG GET bind`.
4. **Comparaison T0/T1 (2 min)** : `evidence/T1/nmap_tcp.nmap` (2 ports : 22, 80),
   `hardening_index=58`, 1 warning, puis lancer :
   ```bash
   python src/compare_exports.py --before results/surface_before.csv \
     --after results/surface_after.csv --out results/comparaison.csv
   streamlit run dashboard/app.py --server.address 127.0.0.1   # http://127.0.0.1:8501
   ```
5. **Questions / limites** : expliquer `filtered` ≠ arrêt du service, les mesures M6/M7
   non applicables en conteneur, et le choix `--top-ports 10000` (6379 manqué en 1000).
