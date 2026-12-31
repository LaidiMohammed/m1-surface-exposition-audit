# m1-surface-exposition-audit

Projet 7 — « Audit de la surface d'exposition et recommandations de durcissement »
(M1 Sécurité Informatique, Piratage éthique et défense des systèmes).

> **Éthique :** toutes les opérations ciblent uniquement le laboratoire Docker isolé
> `p7lab` (réseau interne, aucun port publié sur l'hôte). Cible unique `172.20.0.2`.
> Aucune adresse publique, aucun équipement tiers, aucune donnée réelle. Règles
> d'engagement : `docs/ROE.md`.

**Équipe :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe pédagogique
M1 Sécurité Informatique, Université Oran 1 · **Dépôt public :**
`https://github.com/LaidiMohammed/m1-surface-exposition-audit`

## Résultats mesurés (30–31/12/2026)

| Indicateur | T0 (avant) | T1 (après) |
|---|---:|---:|
| Ports TCP ouverts (`nmap -sS -sV --top-ports 10000 -T3`) | **4** (22, 80, 6379, 8080) | **2** (22, 80) |
| `hardening_index` Lynis 3.0.9 | **55** | **58** |
| Warnings / suggestions Lynis | 2 / 54 | 1 / 52 |

Mesures appliquées et vérifiées : M1 (service résiduel 8080 supprimé), M2 (Redis loopback
+ `protected-mode yes`), M3 (UFW deny incoming + analyste `172.20.0.4` seul), M4 (SSH par
clé, `PermitRootLogin no`, `PasswordAuthentication no`), M5 (`server_tokens off` + 4
en-têtes). Mesures **non appliquées** et documentées comme telles : M6 sysctl et M7 auditd
(limites du conteneur non privilégié). Toutes les sorties brutes sont dans `evidence/T0/`
et `evidence/T1/` (18 fichiers chacun) ; aucun chiffre n'est inventé.

## Reproduction pas à pas

1. **Prérequis** : Docker Desktop (daemon actif), Python 3.10+, Git, ~10 Go libres.
   (Variante VM VirtualBox + Ubuntu Server décrite dans `docs/LAB_COMPARISON.md`.)
2. **Réseau** : `docker compose up -d --build` crée le réseau interne `p7lab`
   (`internal: true`, aucun port publié sur l'hôte).
3. **Cible `p7-target`** (`172.20.0.2`, Ubuntu 24.04.5 LTS) : services initiaux
   volontairement perfectibles — OpenSSH 9.6p1 (mot de passe + `PermitRootLogin yes`),
   nginx 1.24.0 (`0.0.0.0:80`, `server_tokens on`), Redis 7.0.15 (`0.0.0.0`,
   `protected-mode no`), serveur HTTP Python résiduel (`0.0.0.0:8080`) ; `p7-juice`
   (`172.20.0.3:3000`) sur le même réseau interne, non exploité. Le mot de passe
   synthétique est lu depuis `.env` (ignoré par Git, modèle dans `.env.example`).
4. **Retour arrière** : sauvegardes `config/target/*.before` et
   `docker compose down && up --build` (l'image fige l'état T0).
5. **Outils** : Nmap 7.94SVN dans `p7-analyst`, Lynis 3.0.9 dans `p7-target`,
   `pip install -r requirements.txt` sur l'hôte pour le parsing et le dashboard.
6. **T0 puis T1 (mêmes outils et paramètres)** :
   ```bash
   docker exec p7-target /tmp/collect_state.sh /tmp/p7_state   # voir scripts/collect_state.sh
   docker exec p7-analyst nmap -sS -sV --top-ports 10000 -T3 -oA /tmp/nmap_tcp 172.20.0.2
   docker exec p7-target lynis audit system --quick --logfile /tmp/lynis.log --report-file /tmp/lynis-report.dat
   python src/nmap_parser.py --xml evidence/T0/nmap_tcp.xml --annotations config/annotations_T0.csv --out results/surface_before.csv
   python src/nmap_parser.py --xml evidence/T1/nmap_tcp.xml --annotations config/annotations_T1.csv --out results/surface_after.csv
   ```
   `scripts/run_collection.sh T0|T1` automatise la collecte sur un hôte Linux.
7. **Durcissement** : voir `results/mesures_durcissement.csv` et `scripts/hardening_steps.sh`
   (une mesure à la fois, sauvegarde `config/target/*.before`, vérification après chaque changement).
8. **T1 (mêmes outils, mêmes paramètres)** : idem avec `evidence/T1` et
   `results/surface_after.csv`.
9. **Comparaison et dashboard** :
   ```bash
   python src/compare_exports.py --before results/surface_before.csv --after results/surface_after.csv --out results/comparaison.csv
   python -m unittest discover -s tests -v
   streamlit run dashboard/app.py --server.address 127.0.0.1   # http://127.0.0.1:8501
   ```
10. **Rapport** : `docs/rapport_technique.md` (4–6 pages), chiffres tirés de `evidence/T0` et
    `evidence/T1` ; le PDF `docs/rapport_technique.pdf` est généré à partir du Markdown.

## Versions à relever et consigner dans le rapport

`lsb_release -a` (Ubuntu), `nmap --version`, `lynis --version`, `oscap --version`,
`python3 --version`, `nginx -v`, `ssh -V`, `redis-server --version`, `docker --version`.
Dates de collecte UTC et paramètres exacts des scans (`--top-ports 10000 -T3`,
identiques en T0 et T1 ; cf. `evidence/T0/parameters.txt` et `evidence/T1/parameters.txt`).

## Livrables d'analyse et vérifications

- `docs/analyse_surface.md` : analyse service par service (besoin, exposition, CVE,
  ATT&CK défensif, mesure, preuve).
- `docs/cve_table.csv` : CVE par version, CVSS v3.1 vérifié sur NVD le 31/12/2026,
  applicabilité (aucune exploitation).
- `docs/attack_mapping.md` : techniques MITRE ATT&CK en lecture défensive.
- `docs/lynis_index.csv` : 55 (T0) → 58 (T1).
- `demo/demo.md` : déroulé de démonstration 5–8 min et questions probables.
- `results/MANIFEST.sha256` : empreintes de tous les dossiers de `evidence/` et de
  `results/*.csv` ; vérification complète :
  `sha256sum -c results/MANIFEST.sha256 && python -m unittest discover -s tests`.
- Campagnes complémentaires (sans modifier `evidence/T0/` ni `evidence/T1/`) :
  `evidence/T0-disponibilite/`, `evidence/T1-disponibilite/` (10 × HTTP 200, clé SSH,
  refus mot de passe), `evidence/T1-cloisonnement/` (0 port publié, hôte→cible échec,
  analyste→juice 200), `evidence/T1-repetition/` (second Nmap identique),
  `evidence/T0-lynis-complet/` et `evidence/T1-lynis-complet/` (mode complet),
  `evidence/T0-versions-complementaire/` (version Avahi depuis l'image T0 figée).

Tests identiques en T0/T1 : `nmap -sS -sV --top-ports 10000 -T3`,
`lynis audit system --quick`, `sshd -T`, `nginx -T`, `ufw status verbose`,
`apt list --upgradable`, `dpkg-query -W`, `curl -sI http://172.20.0.2/`.

## Sécurité

- Aucun secret (valeurs) dans le dépôt :
  ```bash
  git grep -nE "(BEGIN [A-Z ]*PRIVATE KEY|^[^#]*requirepass [^ ]+|password[=:] *[^ ]{4,}|token[=:] *[^ ]{8,})" -- ':!*.md' ':!evidence/*/lynis.log' ':!evidence/*/lynis_full.log' ':!evidence/*/lynis_full_console.txt'
  ```
  doit retourner 0 ligne. Les seules occurrences de `requirepass` dans le dépôt sont le
  commentaire d'exemple par défaut `# requirepass foobared` de `redis.conf` et les lignes
  de description du test Lynis `DBS-1884` dans les journaux Lynis (aucune valeur réelle). `P7_LAB_PASSWORD` est
  fourni par `.env` (ignoré par Git, modèle `.env.example`) ; la clé SSH éphémère reste
  dans `p7-analyst`.
- Les fichiers `config/target/*.before` et `*.after` sont les configurations réelles
  expurgées de la cible, utilisées pour le retour arrière.
