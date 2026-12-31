# Rapport Technique — Projet 7
## Audit de la surface d'exposition et recommandations de durcissement (laboratoire conteneurisé isolé)

> **Périmètre :** toutes les observations et modifications ont ciblé uniquement `p7-target`
> (`172.20.0.2`) sur le réseau Docker interne `p7lab` (`internal: true`, aucun port publié
> sur l'hôte). Aucune adresse publique, aucune exploitation applicative.

### 1. Problématique

Une machine qui accumule des services par défaut expose une surface d'attaque supérieure
à son besoin fonctionnel. Comment **mesurer** cette exposition avant et après durcissement,
démontrer la réduction obtenue et distinguer une exposition requise d'une exposition
résiduelle, sans jamais nuire aux services nécessaires ? La question directrice :
*quels ports et configurations doivent être retirés ou restreints, et comment prouver le
gain par des comparaisons reproductibles à paramètres identiques ?*

### 2. État de l'art ciblé (théorie ~40 %)

**Surface d'exposition.** Ensemble des points d'entrée accessibles (ports en écoute,
interfaces, versions, protocoles, mécanismes d'authentification, paramètres par défaut).
La réduction de surface (*attack surface reduction*) complète le principe de moindre
privilège : un service non nécessaire doit être désactivé, et un service nécessaire doit
être limité à l'interface et aux sources qui en ont besoin.

**Référentiels.** Les **CIS Benchmarks** (Center for Internet Security) fournissent des
contrôles de durcissement par système ; l'**ANSSI** publie des recommandations de
configuration et de cloisonnement ; **Lynis** (CISOfy) et **OpenSCAP / SCAP Security
Guide** permettent une évaluation locale automatisée. Ces référentiels sont des guides :
chaque contrôle est évalué selon le rôle réel de la machine.

**Limites des outils.** Nmap (`-sS -sV`) observe ce qui répond sur le réseau : un port
`filtered` indique un filtrage (pare-feu), pas l'arrêt du service ; un port `closed`
n'exclut pas un service écoutant sur une autre interface ; l'identification de version
peut être inexacte. Lynis audite la configuration locale du conteneur et produit un
*hardening index* et des avertissements : il ne remplace pas une analyse de risque
métier. Le croisement Nmap (vue réseau) + `ss -tulpen` (vue locale) réduit les faux
positifs.

**Sources citées (consultées le 30/12/2026) :**

| Source | URL | Rôle |
|---|---|---|
| Nmap Reference Guide | https://nmap.org/book/man.html | Options `-sS`, `-sV`, `--top-ports`, `-T3`, états `open`/`filtered` |
| Lynis (CISOfy) | https://cisofy.com/lynis/ | Audit local, `hardening_index`, warnings |
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks | Référentiel de durcissement |
| ANSSI — Guide d'hygiène informatique | https://www.ssi.gouv.fr/guide/guide-dhygiene-informatique/ | Moindre privilège, exposition |
| OpenSCAP / SSG | https://www.open-scap.org/ | Profils CIS (non disponibles ici, justifié §3) |

### 3. Environnement et ressources

| Ressource | Origine / version | Licence | Rôle / limite |
|---|---|---|---|
| Ubuntu Server | image `ubuntu:24.04` (Ubuntu 24.04.5 LTS), Docker Hub | GPL / Ubuntu | cible `p7-target` |
| OWASP Juice Shop | `bkimminich/juice-shop:latest` | MIT | service voisin `p7-juice`, **non exploité** |
| Nmap | 7.94SVN (analyste `p7-analyst`) | GPL-2.0 | scan réseau |
| Lynis | 3.0.9 (cible `p7-target`) | GPL-3.0 | audit local |
| Docker Engine / Desktop | 29.9.3 | Apache-2.0 | isolation `p7lab` `internal: true` |
| Python | 3.12.10 ; pandas, lxml, plotly, streamlit | BSD / Apache-2.0 | parsing XML, comparaison, dashboard |
| openssh-server / nginx / redis-server | 9.6p1 / 1.24.0 / 7.0.15 (Ubuntu) | BSD / BSD / BSD | services de la surface audité |

Le comparatif des environnements (conteneur retenu vs VM Ubuntu Server vs VM Windows)
figure dans `docs/LAB_COMPARISON.md`. Le choix du conteneur est autorisé par la fiche
Projet 7 (§2) et contraint par les ressources de la machine hôte (2,8 Go libres au départ,
VirtualBox absent). Topologie : `topology/topologie.md`. RoE : `docs/ROE.md`.

**Services volontairement présents en T0 :** OpenSSH (mot de passe + `PermitRootLogin yes`),
nginx (`0.0.0.0:80`, `server_tokens on`), Redis (`bind 0.0.0.0`, `protected-mode no`, sans
authentification), serveur HTTP Python résiduel (`0.0.0.0:8080`), et Juice Shop sur le
réseau interne `p7lab` (`3000/tcp`, non publié sur l'hôte).

### 4. Méthodologie (60 % pratique)

1. **Périmètre et RoE** (`docs/ROE.md`) : cible unique `172.20.0.2`, réseau interne sans
   Internet, aucun port publié, retour arrière par `config/target/*.before` et
   `docker compose down && up --build` (l'image fige l'état T0).
2. **T0 — état initial** : `scripts/collect_state.sh` (inventaire lecture seule, sorties
   `ss -tulpen`, `sshd -T`, `nginx -T`, `ufw status`, versions) + `nmap -sS -sV
   --top-ports 10000 -T3` depuis `p7-analyst` + `lynis audit system --quick` sur la cible.
   Tous les fichiers bruts sont dans `evidence/T0/` (18 fichiers, horodatés UTC).
3. **Analyse** : `src/nmap_parser.py` convertit `nmap_tcp.xml` en `results/surface_before.csv`
   et joint les annotations analytiques (`config/annotations_T0.csv` : besoin fonctionnel,
   exposition requise, risque, preuve). Chaque port ouvert est confirmé par `ss -tulpen`.
   *Choix méthodologique relevé par l'expérience :* `--top-ports 1000` omettait le port
   6379 (Redis) ; le passage à `--top-ports 10000`, conservé identiquement en T0 et T1,
   corrige ce biais d'échantillonnage.
4. **Priorisation** : exposition réseau inutile > authentification faible > configuration
   par défaut > confort (`results/mesures_durcissement.csv`).
5. **Application contrôlée** : mesures M1 à M7 appliquées une à une, avec sauvegarde
   `config/target/*.before` et vérification après chaque changement (M6 et M7 documentées
   comme **non appliquées**).
6. **T1 — nouvelle collecte** : exactement les mêmes outils et paramètres, dans
   `evidence/T1/` (18 fichiers) ; `results/surface_after.csv` et
   `src/compare_exports.py` → `results/comparaison.csv`.
7. **Restitution** : dashboard Streamlit local (`dashboard/app.py`, lecture seule de
   `results/*.csv`, aucun appel réseau) et `demo/demo.md`.

### 5. Expérimentations et résultats

**Surface TCP de `p7-target` vue depuis `p7-analyst` (Nmap 7.94SVN, `--top-ports 10000 -T3`) :**

| Port | T0 (service, version) | T1 (service, version) | Besoin / exposition | Risque T0 → T1 |
|---:|---|---|---|---|
| 22/tcp | open — OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 | open — OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 | oui / oui (admin analyste) | moyen → faible |
| 80/tcp | open — nginx 1.24.0 (Ubuntu) | open — nginx (version masquée) | oui / oui (HTTP) | moyen → faible |
| 6379/tcp | open — Redis key-value store 7.0.15 | **non visible** (UFW `filtered`, service sur `127.0.0.1`) | non / non | élevé → neutralisé |
| 8080/tcp | open — SimpleHTTPServer 0.6 (Python 3.12.3) | **supprimé** | non / non | élevé → supprimé |

**Réduction mesurée : 4 ports ouverts en T0 → 2 ports ouverts en T1** ; 8 364 autres ports
TCP passent de `closed` (T0) à `filtered` (T1, `evidence/T1/nmap_tcp.nmap`).

**Lynis 3.0.9 (audit local) :**

| Indicateur | T0 | T1 |
|---|---:|---:|
| `hardening_index` | **55** | **58** |
| `warning[]` | 2 (`FIRE-4512`iptables sans règles ; `LOGG-2138` klogd) | 1 (`LOGG-2138`) |
| `suggestion[]` | 54 | 52 |

**Mesures appliquées et vérifiées (M1–M5) :**

| ID | Mesure | Vérification réelle |
|---|---|---|
| M1 | Arrêt du service résiduel 8080 et retrait de `entrypoint.sh` | `ss -tulpn` : plus d'écoute sur 8080 ; Nmap T1 : absent |
| M2 | Redis `bind 127.0.0.1 ::1`, `protected-mode yes` | `redis-cli CONFIG GET bind` → `127.0.0.1 ::1` ; `protected-mode` → `yes` |
| M3 | UFW `default deny incoming`, SSH/HTTP depuis `172.20.0.4` | `ufw status verbose` actif ; Nmap T1 : 6379/8080 `filtered`, `curl` et SSH OK |
| M4 | SSH `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3` | `sshd -T` confirmé ; connexion par clé ed25519 `SSH_KEY_OK` |
| M5 | `server_tokens off` + 4 en-têtes HTTP | `curl -I` : `Server: nginx` (sans version) + CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |

**Mesures non appliquées (documentées comme échecs, non comptées comme réussites) :**
- **M6 (sysctl)** : `sysctl -p` renvoie `Read-only file system` (`/proc/sys` non modifiable
  dans un conteneur non privilégié). Le fichier `99-p7-hardening.conf` est fourni pour
  un déploiement sur VM.
- **M7 (auditd)** : `service auditd start` échoue (`CAP_AUDIT_CONTROL` absent).

**Service voisin `p7-juice` :** `evidence/T0/nmap_juice.xml` et `evidence/T1/nmap_juice.xml`
montrent `3000/tcp` ouvert sur `172.20.0.3` (Juice Shop, Nmap ne reconnaît pas la version).
Ce service reste sur `p7lab`, **jamais publié sur l'hôte** ; ses failles applicatives sont
hors périmètre du Projet 7 (aucune exploitation).

### 6. Discussion : faits, hypothèses, limites

**FAITS OBSERVÉS.** Tous les chiffres ci-dessus proviennent de `evidence/T0/` et
`evidence/T1/` (Nmap XML, `lynis-report.dat`, `listening_sockets.txt`, `ufw.txt`,
`sshd_effective.txt`, `nginx_effective.txt`). Aucun résultat n'est inventé ; les deux
mesures impossibles sont classées `verifie=non`.

**HYPOTHÈSES.** La réduction de 4 à 2 ports ouverts et l'augmentation du `hardening_index`
de 55 à 58 traduisent une baisse réelle de la surface exposée depuis le réseau `p7lab`.
Le passage de 2 à 1 avertissement Lynis confirme la correction du pare-feu (`FIRE-4512`).

**LIMITES.** (1) Conteneur non privilégié : `/proc/sys` et `auditd` inaccessibles (M6, M7) ;
un VM Ubuntu complète permettrait ces deux mesures. (2) `filtered` ≠ service arrêté :
Redis écoute encore sur loopback (volontaire, pour les clients locaux) ; UFW complète M2.
(3) `--top-ports 10000` ne couvre pas les 65 535 ports ; les ports > 10 000 ne sont pas
évalués. (4) Nmap ne voit que ce qui répond depuis `p7-analyst` ; le croisement avec `ss`
est nécessaire. (5) Laboratoire pédagogique, non représentatif d'une production. (6) La
clé SSH éphémère et le mot de passe synthétique restent hors du dépôt.

**ERREURS POSSIBLES.** Identification de service approximative pour `p7-juice` (`ppp?`)
due à la bannière HTTP de la SPA ; `hardening_index` Lynis dépend du profil de conteneur
et n'est pas transposable tel quel à une VM ; la comparaison n'est valide qu'à paramètres
Nmap strictement identiques (vérifié dans `evidence/T0/parameters.txt` et `T1/`).

### 7. Recommandations priorisées

1. **Déployer M6 et M7 sur une VM Ubuntu complète** (sysctl + auditd) avec profil CIS
   OpenSCAP, non réalisables dans ce conteneur.
2. **Restreindre encore `p7-juice`** : le placer derrière le proxy nginx de `p7-target`
   et supprimer son exposition directe sur `p7lab` si l'application n'est pas appelée
   directement par l'analyste.
3. **Installer `fail2ban`** (suggestion Lynis `DEB-0880`) et `unattended-upgrades`
   (`PKGS-7420`) sur une image connectée aux mises à jour.
4. **Étendre le scan aux 65 535 ports TCP** (`-p-`, temps de scan plus long) pour une
   campagne de validation finale, en conservant les mêmes paramètres T0/T1.
5. **Automatiser la vigie** : exécuter `collect_state.sh` + `compare_exports.py`
   périodiquement et alerter sur tout port `ajouté` ou `interface modifiée`.

### 8. Annexes

Fichiers d'état avant/après expurgés : `config/target/*.before` et `*.after`,
`config/annotations_T0.csv`, `config/annotations_T1.csv`, `config/ufw_rules.md`.
Commandes exactes et versions : `evidence/T0/parameters.txt`, `evidence/T1/parameters.txt`,
`README.md`. Tests unitaires du comparateur : `tests/test_compare.py`
(fixtures synthétiques, distinctes des preuves de laboratoire).
