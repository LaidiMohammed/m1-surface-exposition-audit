# FICHE TECHNIQUE — Projet 7 : Audit de la surface d'exposition

## 1. Identité du projet
- **Titre :** Audit de la surface d'exposition et recommandations de durcissement
- **Matière :** Piratage éthique et défense des systèmes (Projet 7)
- **Équipe :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe pédagogique M1 Sécurité Informatique, Université Oran 1
- **Date :** 31/12/2026
- **Dépôt public :** `https://github.com/LaidiMohammed/m1-surface-exposition-audit`

## 2. Objectif
Évaluer la surface d'exposition d'une machine de laboratoire administrée, distinguer
exposition requise / résiduelle, appliquer un durcissement contrôlé et mesurer le gain
avant/après à paramètres identiques. « Une liste de ports ne suffit pas : chaque port est
relié à un besoin fonctionnel, un niveau d'exposition et une mesure. »

## 3. Topologie et interfaces
| Conteneur | Adresse (`p7lab`, `internal: true`) | Ports | Publiés sur l'hôte |
|---|---|---|---:|
| `p7-target` (cible, Ubuntu 24.04.5) | `172.20.0.2` | T0 : 22, 80, 6379, 8080 / T1 : 22, 80 | **0** |
| `p7-analyst` (Nmap 7.94SVN) | `172.20.0.4` | aucun | **0** |
| `p7-juice` (Juice Shop, témoin voisin) | `172.20.0.3` | 3000 (interne uniquement, non exploité) | **0** |

Réseau Docker `p7lab` (`internal: true`) : aucune route vers Internet, aucun port publié.

## 4. Dataset / ressources de départ
Les jeux de comparaison sont les exports **T0 / T1** (`evidence/T0/`, `evidence/T1/`,
18 fichiers chacun) : Nmap XML/TXT/GNMAP, `lynis-report.dat`, `ss -tulpen`, `sshd -T`,
`nginx -T`, `ufw status verbose`, `apt list --upgradable`, versions exactes des paquets.
Référentiels : CIS Benchmarks, ANSSI (hygiène informatique), NVD API 2.0, MITRE ATT&CK
(lecture défensive), Lynis 3.0.9. Détail : `docs/LAB_COMPARISON.md` et rapport §2–§3.

## 5. Comptes de test
- `labadmin` : compte synthétique créé dans l'image de laboratoire, mot de passe de test
  fourni à l'exécution par `.env` (ignoré par Git, modèle `.env.example`), jamais publié.
- Clé ed25519 éphémère générée dans `p7-analyst` pour la connexion SSH après M4 ; elle
  reste dans le conteneur analyste et n'est jamais exportée dans le dépôt.
- Aucun compte réel, aucun secret dans les livrables (`git grep` vérifié).

## 6. RoE et sauvegarde
Cible unique `172.20.0.2` ; aucun scan hors `p7lab` ; retours arrière dans
`config/target/*.before` et `docker compose down && up --build`. Détail : `docs/ROE.md`.

## 7. Résultats mesurés (30–31/12/2026)

| Indicateur | T0 (avant) | T1 (après) |
|---|---:|---:|
| Ports TCP ouverts (`nmap -sS -sV --top-ports 10000 -T3`) | **4** (22, 80, 6379, 8080) | **2** (22, 80) |
| `hardening_index` Lynis 3.0.9 | **55** | **58** |
| Warnings / suggestions Lynis | 2 / 54 | 1 / 52 |

Mesures appliquées et vérifiées : **M1–M5, M8–M12** (10 mesures), dont M8 (mises à jour
`apt full-upgrade` au build, `apt-cache policy` Installed = Candidate et correctif
`CVE-2024-6387.patch` vérifié dans le changelog Ubuntu), M9 (`LoginGraceTime 30`,
`MaxAuthTries 3`), M10 (`purge avahi-daemon`), M11 (`limit_req` nginx), M12 (`chmod 600`
clés SSH). Mesures **non appliquées** : M6 sysctl et M7 auditd (limites du conteneur).

## 8. Étapes détaillées (du périmètre à l'évaluation)

| Étape | Action | Fichier produit |
|---|---|---|
| 1. Périmètre | RoE, topologie, réseau `p7lab` isolé | `docs/ROE.md`, `topology/topologie.md` |
| 2. État initial T0 | `collect_state.sh`, Nmap, Lynis `--quick` | `evidence/T0/` (18 fichiers), `results/surface_before.csv` |
| 3. Analyse de surface | Besoin fonctionnel, exposition requise/résiduelle | `docs/analyse_surface.md`, `config/annotations_T0.csv` |
| 4. CVE / ATT&CK | Applicabilité par version et configuration, sans exploitation | `docs/cve_table.csv`, `docs/attack_mapping.md` |
| 5. Priorisation | Exposition inutile > authentification > défaut > confort | `results/mesures_durcissement.csv` |
| 6. Application contrôlée | Une mesure à la fois, sauvegarde et vérification | `scripts/hardening_steps.sh`, `config/target/*.before` et `*.after` |
| 7. Nouvelle collecte T1 | Mêmes outils et paramètres qu'en T0 | `evidence/T1/` (18 fichiers), `evidence/T1/collect_date.txt` |
| 8. Comparaison | Export après, différences, indice Lynis | `results/surface_after.csv`, `results/comparaison.csv`, `docs/lynis_index.csv` |
| 9. Évaluation et restitution | Rapport, fiche, dashboard, démo, empreintes | `docs/rapport_technique.md/.pdf`, `dashboard/app.py`, `demo/demo.md`, `results/MANIFEST.sha256` |

## 9. Outils et bibliothèques (versions exactes)

Autorisés par le sujet P7 : **Nmap**, **Lynis**, outils natifs de pare-feu (`ufw`) et de
gestion des services, **Python**, **pandas**, scripts Bash/PowerShell.

| Outil | Version | Rôle |
|---|---|---|
| Nmap | 7.94SVN | Découverte réseau (`-sS -sV --top-ports 10000 -T3`) |
| Lynis | 3.0.9 | Audit local (`audit system --quick`, `hardening_index`) |
| Python | 3.12.10 | Parsing XML, comparaison, dashboard |
| pandas | 3.1.2 | Normalisation et comparaison des CSV |
| lxml | 6.2.1 | Parsing `nmap_tcp.xml` |
| plotly | 7.3.0 | Graphique avant/après |
| streamlit | 1.69.0 | Tableau de bord local (`127.0.0.1:8501`) |
| Docker Desktop | 29.9.3 | Isolation `p7lab` (`internal: true`) |

`p7-juice` (OWASP Juice Shop, `172.20.0.3:3000`) sert de **service voisin** sur le réseau
interne : aucun port n'est publié sur l'hôte (`docker-compose.yml`), aucune exploitation
n'est réalisée ; aucun test de non-accès n'est annoncé.

## 10. FAQ

- **Pourquoi Nmap affiche `filtered` et non `closed` ?** Un pare-feu (UFW en T1) bloque la
  réponse sans envoyer de RST ; le service peut toutefois rester en écoute sur une autre
  interface (Redis sur `127.0.0.1`). Voir `evidence/T0/nmap_tcp.nmap` (ligne 4 : `closed`),
  `evidence/T1/nmap_tcp.nmap` (ligne 4 : `filtered`), `evidence/T1/ufw.txt`.
- **Pourquoi M6 et M7 ne sont-ils pas appliqués ?** `/proc/sys` est en lecture seule et
  `CAP_AUDIT_CONTROL` est absent du conteneur non privilégié ; ces limites sont tracées
  avec `verifie=non` dans `results/mesures_durcissement.csv` (lignes 7–8).
- **Pourquoi `--top-ports 10000` ?** Avec `--top-ports 1000`, le port 6379 (Redis) n'était
  pas couvert : biais d'échantillonnage documenté au rapport §4 (étape 3) et §6 (limite 3).
  Le même paramètre est utilisé en T0 et T1.

## 11. Livrables
`docs/rapport_technique.md/.pdf`, `docs/fiche_technique.md/.pdf`, `docs/ROE.md`,
`docs/LAB_COMPARISON.md`, `docs/analyse_surface.md`, `docs/cve_table.csv`,
`docs/attack_mapping.md`, `docs/lynis_index.csv`, `topology/topologie.md`,
`evidence/T0/` et `T1/`, `results/*.csv`, `src/*.py`, `tests/test_compare.py`,
`dashboard/app.py`, `demo/demo.md`, `README.md`.
