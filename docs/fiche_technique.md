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

## 8. Livrables
`docs/rapport_technique.md/.pdf`, `docs/fiche_technique.md/.pdf`, `docs/ROE.md`,
`docs/LAB_COMPARISON.md`, `docs/analyse_surface.md`, `docs/cve_table.csv`,
`docs/attack_mapping.md`, `docs/lynis_index.csv`, `topology/topologie.md`,
`evidence/T0/` et `T1/`, `results/*.csv`, `src/*.py`, `tests/test_compare.py`,
`dashboard/app.py`, `demo/demo.md`, `README.md`.
