# FICHE TECHNIQUE — Projet 7 : Audit de la surface d'exposition

## 1. Identité du projet
- **Titre :** Audit de la surface d'exposition et recommandations de durcissement
- **Matière :** Piratage éthique et défense des systèmes (Projet 7)
- **Équipe :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe pédagogique M1 Sécurité Informatique, Université Oran 1
- **Date :** 31/12/2026
- **Dépôt :** `m1-surface-exposition-audit` (public)

## 2. Objectif
Évaluer la surface d'exposition d'une machine de laboratoire administrée, distinguer
exposition requise / résiduelle, appliquer un durcissement contrôlé et mesurer le gain
avant/après à paramètres identiques.

## 3. Environnement
- Hôte Windows, Docker Desktop 29.9.3, réseau `p7lab` (`internal: true`, 0 port publié).
- `p7-target` (`172.20.0.2`) : Ubuntu 24.04.5 LTS, OpenSSH 9.6p1, nginx 1.24.0,
  Redis 7.0.15, serveur Python résiduel 8080, Lynis 3.0.9.
- `p7-analyst` (`172.20.0.4`) : Nmap 7.94SVN, curl, ssh.
- `p7-juice` (`172.20.0.3:3000`) : service voisin OWASP Juice Shop, non exploité.

## 4. RoE et sauvegarde
Cible unique `172.20.0.2` ; aucun scan hors `p7lab` ; retours arrière dans
`config/target/*.before` et `docker compose down && up --build`. Détail : `docs/ROE.md`.

## 5. Résultats mesurés (30–31/12/2026)

| Indicateur | T0 | T1 |
|---|---:|---:|
| Ports TCP ouverts (Nmap `--top-ports 10000 -T3`) | 4 (22, 80, 6379, 8080) | 2 (22, 80) |
| `hardening_index` Lynis 3.0.9 | 55 | 58 |
| Warnings Lynis | 2 | 1 |
| Suggestions Lynis | 54 | 52 |

Mesures vérifiées : M1 (service 8080 supprimé), M2 (Redis loopback + `protected-mode yes`),
M3 (UFW deny incoming + analyste seul), M4 (SSH clé seule, `PermitRootLogin no`),
M5 (`server_tokens off` + 4 en-têtes HTTP).
Mesures non appliquées (limites du conteneur, documentées telles quelles) : M6 sysctl
(`/proc/sys` lecture seule), M7 auditd (`CAP_AUDIT_CONTROL` absent).

## 6. Livrables
`docs/rapport_technique.md/.pdf`, `docs/ROE.md`, `docs/LAB_COMPARISON.md`,
`topology/topologie.md`, `evidence/T0/` et `T1/` (18 fichiers chacun),
`results/surface_before.csv`, `surface_after.csv`, `comparaison.csv`,
`mesures_durcissement.csv`, `src/nmap_parser.py`, `src/compare_exports.py`,
`tests/test_compare.py`, `dashboard/app.py`, `demo/demo.md`, `README.md`.
