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
gain par des comparaisons reproductibles à paramètres identiques ?* **Une liste de ports ne
suffit pas : chaque port est relié à un besoin fonctionnel, un niveau d'exposition et une
mesure** (`docs/analyse_surface.md`).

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

**CVE / CVSS v3.1 et ATT&CK (lecture défensive).** Le risque de version est évalué par
correspondance de versions et de configuration (NVD API 2.0, avis Ubuntu), **jamais par
exploitation** : on établit la version exacte, les versions affectées, la version corrigée,
puis l'atteignabilité dans la configuration réelle (`applicable`, `non applicable`,
`à confirmer`). Le score CVSS v3.1 (FIRST) quantifie la gravité intrinsèque ; il ne
prouve pas l'exploitabilité dans notre laboratoire. La cartographie MITRE ATT&CK est
utilisée **côté défense** : à chaque surface exposée on associe une technique et la mesure
qui la réduit (`docs/attack_mapping.md`).

**Sources citées (consultées le 30–31/12/2026) :**

| Source | URL | Rôle |
|---|---|---|
| Nmap Reference Guide | https://nmap.org/book/man.html | Options `-sS`, `-sV`, `--top-ports`, `-T3`, états `open`/`filtered` |
| Lynis (CISOfy) | https://cisofy.com/lynis/ | Audit local, `hardening_index`, warnings |
| CIS Benchmarks | https://www.cisecurity.org/cis-benchmarks | Référentiel de durcissement |
| ANSSI — Guide d'hygiène informatique | https://www.ssi.gouv.fr/guide/guide-dhygiene-informatique/ | Moindre privilège, exposition |
| OpenSCAP / SSG | https://www.open-scap.org/ | Profils CIS (non disponibles ici, justifié §3) |
| NVD API 2.0 / CVSS v3.1 | https://nvd.nist.gov/ · https://www.first.org/cvss/v3.1/specification-document | Scores et plages de versions vérifiés le 31/12/2026 |
| MITRE ATT&CK | https://attack.mitre.org/ | Techniques défensives (T1046, T1110, T1078, T1592, T1190, T1552), consultées le 31/12/2026 |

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
4. **Analyse CVE sans exploitation** : relevé des versions exactes (`evidence/T0/versions.txt`),
   recherche par version dans NVD et avis Ubuntu, puis vérification de l'atteignabilité par
   la configuration (`docs/cve_table.csv`). Règle : *une CVE n'est pas une preuve* ; on
   établit version → configuration → applicabilité. Règle : *une mesure = une trace*
   (constat source, commande, test de vérification, retour arrière, ligne dans
   `results/mesures_durcissement.csv`, `verifie=oui` uniquement si le test passe).
5. **Priorisation** : exposition réseau inutile > authentification faible > configuration
   par défaut > confort (`results/mesures_durcissement.csv`).
6. **Application contrôlée** : mesures M1–M5 et M8–M12 appliquées une à une, avec
   sauvegarde `config/target/*.before` et vérification après chaque changement (M6 et M7
   documentées comme **non appliquées**).
7. **T1 — nouvelle collecte** : exactement les mêmes outils et paramètres, dans
   `evidence/T1/` (18 fichiers) ; `results/surface_after.csv` et
   `src/compare_exports.py` → `results/comparaison.csv`.
8. **Restitution** : dashboard Streamlit local (`dashboard/app.py`, lecture seule de
   `results/*.csv` et `docs/cve_table.csv`, aucun appel réseau) et `demo/demo.md`.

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

**Campagne complémentaire Lynis (mode complet, sans `--quick`, mêmes paramètres) :**
`hardening_index` 55 → 58, warnings 2 → 1, suggestions 53 → 52
(`evidence/T0-lynis-complet/lynis_full-report.dat`, `evidence/T1-lynis-complet/lynis_full-report.dat`,
`docs/lynis_complet.csv`). Le mode `--quick` et le mode complet concordent sur l'indice.

**Disponibilité après durcissement (`evidence/T0-disponibilite/`, `evidence/T1-disponibilite/`) :**
10 requêtes `curl` identiques de l'analyste vers le service HTTP : **10 × HTTP 200 en T0** et
**10 × HTTP 200 en T1** ; connexion SSH par clé en T1 : `exit_code=0` ; tentative par mot de
passe (sans fournir de mot de passe réel, `BatchMode=yes`) : `Permission denied (publickey)`,
`exit_code=255`. Le durcissement n'a dégradé ni le service HTTP ni l'accès SSH par clé.

**Cloisonnement (`evidence/T1-cloisonnement/`) :** `docker port p7-target` et
`docker port p7-juice` ne déclarent **aucun port publié** sur l'hôte ; depuis l'hôte,
`curl --max-time 5 http://127.0.0.1:80/` échoue (`000`) ; depuis `p7-analyst`,
`curl -sI http://172.20.0.3:3000/` répond `HTTP/1.1 200 OK` (service voisin interne,
non exploité). Ce test confirme que le réseau `p7lab` isole la cible de l'hôte.

**Reproductibilité du scan T1 (`evidence/T1-repetition/nmap_tcp_rep.nmap`) :** second
scan `nmap -sS -sV --top-ports 10000 -T3` → **2 ports ouverts (22, 80), 8 366 `filtered`**,
identique à `evidence/T1/nmap_tcp.nmap`.

![Ports TCP ouverts avant/après](figures/ports_avant_apres.svg)
*Figure 2 — Ports TCP ouverts T0 vs T1. Source : `results/surface_before.csv`,
`results/surface_after.csv` (Nmap `--top-ports 10000 -T3`).*

![Indice Lynis avant/après](figures/lynis_avant_apres.svg)
*Figure 3 — `hardening_index` Lynis 3.0.9 en modes `--quick` et complet. Source :
`docs/lynis_index.csv`, `docs/lynis_complet.csv`.*

**Lecture du vecteur CVSS v3.1 (`docs/cve_table.csv`).** Pour CVE-2024-6387,
`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` (8,1 HIGH) signifie : accès réseau (`AV:N`),
complexité d'attaque élevée (`AC:H`), aucun privilège (`PR:N`) ni interaction utilisateur
(`UI:N`) requis, portée inchangée (`S:U`), impact fort sur confidentialité, intégrité et
disponibilité (`C:H/I:H/A:H`). Le score seul ne suffit pas à conclure à l'exploitabilité :
le paquet Ubuntu installé contient le correctif rétroporté `CVE-2024-6387.patch`, et
`LoginGraceTime 30` + l'authentification par clé réduisent la fenêtre d'exposition (M4, M8, M9).

**Analyse par service (constat → risque → mesure → effet sur la disponibilité).**
Synthèse de `docs/analyse_surface.md` : **OpenSSH** (mot de passe + root en T0 → T1110 →
M4/M9, clé seule, HTTP/SSH vérifiés 200 / `exit_code=0`) ; **nginx** (version révélée et
sans limite de débit → T1592/T1190 → M5/M11, `curl -I` 200 avec en-têtes) ; **Redis**
(`0.0.0.0` sans auth → configuration critique → M2/M3, loopback + UFW, clients locaux
conservés) ; **Python 8080** (service résiduel → T1046 → M1, supprimé sans impact) ;
**Avahi** (paquet inutile → surface logicielle → M10, `purge` sans impact).

**CVE par version (NVD API 2.0 consulté le 31/12/2026, `docs/cve_table.csv` — aucune exploitation) :**

| Logiciel T0 | CVE | CVSS v3.1 | Applicabilité au labo | Conclusion |
|---|---|---:|---|---|
| OpenSSH 9.6p1 | CVE-2024-6387 (regreSSHion) | **8,1 HIGH** | Version upstream dans la plage 8,5p1–9,7p1, **mais** `debian/patches/CVE-2024-6387.patch` vérifié dans `changelog.Debian.gz` du paquet Ubuntu 9.6p1-3ubuntu13.20 | Neutralisée par M8 (paquet à jour) + M4/M9 (`LoginGraceTime 30`, clé seule) |
| nginx 1.24.0 | CVE-2024-7347 (mp4) | **4,7 MEDIUM** | `--with-http_mp4_module` présent (`nginx -V`) mais aucune directive `mp4` dans un `location` (`nginx -T`) | **Non applicable** (configuration) |
| Redis 7.0.15 | CVE-2023-41056 | **8,1 HIGH** | Versions affectées 7,0.9–7,0.14 ; notre version 7,0.15 est la version corrigée | **Non applicable** par version |
| Redis (config) | non-CVE : `0.0.0.0`, sans auth | — (critique qualitatif) | Critique en T0, résolue en T1 | M2 + M3 |

Le risque majeur de T0 provenait donc d'une **mauvaise configuration** (Redis sans auth,
SSH avec root et mot de passe) davantage que d'une CVE exploitable dans ce laboratoire.

**Mesures appliquées et vérifiées (M1–M5, M8–M12) :**

| ID | Mesure | Vérification réelle |
|---|---|---|
| M1 | Arrêt du service résiduel 8080 et retrait de `entrypoint.sh` | `ss -tulpn` : plus d'écoute sur 8080 ; Nmap T1 : absent |
| M2 | Redis `bind 127.0.0.1 ::1`, `protected-mode yes` | `redis-cli CONFIG GET bind` → `127.0.0.1 ::1` ; `protected-mode` → `yes` |
| M3 | UFW `default deny incoming`, SSH/HTTP depuis `172.20.0.4` | `ufw status verbose` actif ; Nmap T1 : 6379/8080 `filtered`, `curl` et SSH OK |
| M4 | SSH `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3` | `sshd -T` confirmé ; connexion par clé ed25519 `SSH_KEY_OK` |
| M5 | `server_tokens off` + 4 en-têtes HTTP | `curl -I` : `Server: nginx` (sans version) + CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| M8 | `apt-get update && apt-get -y full-upgrade` au build de l'image | `apt-cache policy` : `Installed = Candidate` ; `CVE-2024-6387.patch` présent dans le changelog Ubuntu |
| M9 | `LoginGraceTime 30`, `MaxAuthTries 3` | `sshd -T` : `logingracetime 30`, `maxauthtries 3` |
| M10 | `apt-get purge -y avahi-daemon` | `dpkg-query` : plus de paquet `avahi-daemon` |
| M11 | `limit_req` nginx (10 r/s, burst 20) | `nginx -t` OK + `service nginx reload` + `curl -I` 200 avec en-têtes |
| M12 | `chmod 600` clés hôtes SSH, `644` `sshd_config` | `stat -c '%a %n'` : `600` sur les 3 clés, `644` sur `sshd_config` |

**Mesures non appliquées (documentées comme échecs, non comptées comme réussites) :**
- **M6 (sysctl)** : `sysctl -p` renvoie `Read-only file system` (`/proc/sys` non modifiable
  dans un conteneur non privilégié). Le fichier `99-p7-hardening.conf` est fourni pour
  un déploiement sur VM.
- **M7 (auditd)** : `service auditd start` échoue (`CAP_AUDIT_CONTROL` absent).

**Service voisin `p7-juice` :** `evidence/T0/nmap_juice.xml` et `evidence/T1/nmap_juice.xml`
montrent `3000/tcp` ouvert sur `172.20.0.3` (Juice Shop, Nmap ne reconnaît pas la version).
Ce service reste sur `p7lab`, **jamais publié sur l'hôte** (`docker-compose.yml`, aucune
directive `ports:`) : il sert de **service voisin** pour vérifier la conception du cloisonnement
du laboratoire, sans qu'aucun test de non-accès ni aucune exploitation applicative ne soit
annoncé.

### 6. Discussion : faits, hypothèses, limites

**FAITS OBSERVÉS.** Tous les chiffres ci-dessus proviennent de `evidence/T0/` et
`evidence/T1/` (Nmap XML, `lynis-report.dat`, `listening_sockets.txt`, `ufw.txt`,
`sshd_effective.txt`, `nginx_effective.txt`). Aucun résultat n'est inventé ; les deux
mesures impossibles sont classées `verifie=non`.

**HYPOTHÈSES.** La réduction de 4 à 2 ports ouverts et l'augmentation du `hardening_index`
de 55 à 58 traduisent une baisse réelle de la surface exposée depuis le réseau `p7lab`.
Le passage de 2 à 1 avertissement Lynis confirme la correction du pare-feu (`FIRE-4512`).

**LIMITES.** (1) Conteneur non privilégié : `/proc/sys` et `auditd` inaccessibles (M6, M7) ;
une VM Ubuntu complète permettrait ces deux mesures. (1bis) Aucune CVE n'a été exploitée :
l'applicabilité repose sur les versions et la configuration, et la cartographie ATT&CK
(`docs/attack_mapping.md`) est strictement défensive. (2) `filtered` ≠ service arrêté :
Redis écoute encore sur loopback (volontaire, pour les clients locaux) ; UFW complète M2.
(3) `--top-ports 10000` ne couvre pas les 65 535 ports ; les ports > 10 000 ne sont pas
évalués. (4) Nmap ne voit que ce qui répond depuis `p7-analyst` ; le croisement avec `ss`
est nécessaire. (5) Laboratoire pédagogique, non représentatif d'une production. (6) La
clé SSH éphémère et le mot de passe synthétique restent hors du dépôt. (6bis) Le mode `--quick` et le mode complet de Lynis ont été comparés : les deux donnent
`hardening_index` 55 (T0) → 58 (T1), avec 2 → 1 warning ; les campagnes T0 complémentaires
(disponibilité, Lynis complet, version Avahi) ont été exécutées depuis l'image T0 figée
(`sha256:eb506bf…`) sur un réseau interne temporaire, sans modifier `evidence/T0/`.
Le gain Lynis reste modeste car les contrôles noyau sont inaccessibles en conteneur ;
la mesure principale du durcissement porte sur la surface réseau (4 → 2 ports). (7) Le fichier
`evidence/T1/parameters.txt` porte un horodatage écrit avant la re-collecte ; la date de
référence est celle de `evidence/T1/collect_date.txt` (2026-12-31T16:56:39Z).

**ERREURS POSSIBLES.** Identification de service approximative pour `p7-juice` (`ppp?`)
due à la bannière HTTP de la SPA ; `hardening_index` Lynis dépend du profil de conteneur
et n'est pas transposable tel quel à une VM ; la comparaison n'est valide qu'à paramètres
Nmap strictement identiques (vérifié dans `evidence/T0/parameters.txt` et `T1/`).

### 7. Recommandations priorisées

1. **Mises à jour** : conserver M8 (`apt full-upgrade` au build) et ajouter
   `unattended-upgrades` (suggestion Lynis `PKGS-7420`) sur une image connectée aux
   correctifs ; vérifier l'applicabilité des CVE par version après chaque mise à jour.
2. **Configuration SSH** : maintenir clé seule, `PermitRootLogin no`, `MaxAuthTries 3`,
   `LoginGraceTime 30` (M4, M9) ; envisager `fail2ban` (suggestion `DEB-0880`).
3. **Réseau et pare-feu** : conserver UFW deny par défaut (M3), `limit_req` nginx (M11)
   et le loopback Redis (M2) ; placer `p7-juice` derrière le proxy nginx si son accès
   direct depuis `p7lab` n'est pas nécessaire.
4. **Journalisation et noyau sur VM** : déployer M6 (sysctl) et M7 (auditd) sur une VM
   Ubuntu complète avec profil CIS OpenSCAP, non réalisables dans ce conteneur.
5. **Validation complémentaire** : étendre le scan aux 65 535 ports TCP (`-p-`) et
   comparer Lynis en mode complet, à paramètres identiques T0/T1.
6. **Automatiser la vigie** : exécuter `collect_state.sh` + `compare_exports.py`
   périodiquement et alerter sur tout port `ajouté` ou `interface modifiée`.

### 8. Correspondance chiffre → fichier → ligne

Chaque affirmation chiffrée du rapport renvoie à une ligne précise d'un fichier de
`evidence/`, `results/` ou `docs/` (numéros de ligne relevés sur les fichiers committés).

| Affirmation chiffrée | Fichier | Ligne(s) |
|---|---|---|
| T0 : 4 ports ouverts (22, 80, 6379, 8080) ; 8 364 `closed` | `evidence/T0/nmap_tcp.nmap` | 4, 6–9 |
| T1 : 2 ports ouverts (22, 80) ; 8 366 `filtered` | `evidence/T1/nmap_tcp.nmap` | 4, 6–7 |
| Redis `0.0.0.0:6379` (T0) → `127.0.0.1:6379` (T1) | `evidence/T0/listening_sockets.txt` · `evidence/T1/listening_sockets.txt` | 5 · 4 |
| UFW `inactive` (T0) → `active`, SSH/HTTP depuis `172.20.0.4` (T1) | `evidence/T0/ufw.txt` · `evidence/T1/ufw.txt` | 1 · 1, 8–9 |
| Lynis 3.0.9 : `hardening_index` 55 (T0) → 58 (T1) | `evidence/T0/lynis-report.dat` · `evidence/T1/lynis-report.dat` · `docs/lynis_index.csv` | 357 · 367 · 2–3 |
| Warnings 2 (T0 : `FIRE-4512`, `LOGG-2138`) → 1 (T1 : `LOGG-2138`) | `evidence/T0/lynis-report.dat` · `evidence/T1/lynis-report.dat` | 175, 278 · 288 |
| Suggestions 54 (T0) → 52 (T1) | `docs/lynis_index.csv` (comptes de `suggestion[]=`) | 2–3 |
| Versions : lynis 3.0.9-1, nginx 1.24.0, OpenSSH 9.6p1, Redis 7.0.15 | `evidence/T0/versions.txt` · `evidence/T1/versions.txt` | 1–4 · 1–4 |
| SSH T1 : `permitrootlogin no`, `passwordauthentication no`, `maxauthtries 3`, `logingracetime 30` | `evidence/T1/sshd_effective.txt` | 15, 30, 8, 6 |
| nginx T1 : `server_tokens off` + 4 `add_header` | `evidence/T1/nginx_effective.txt` | 190–194 |
| Mesures M1 à M12 et `verifie` (10 `oui`, 2 `non`) | `results/mesures_durcissement.csv` | 2–13 |
| CVE-2024-6387 (8,1 HIGH), CVE-2024-7347 (4,7 MEDIUM), CVE-2023-41056 (8,1 HIGH) | `docs/cve_table.csv` (scores NVD, hors `evidence/`) | 2–4 |
| M10 : `avahi-daemon 0.8-13ubuntu6.3` (image T0 figée) | `evidence/T0-versions-complementaire/dpkg_avahi.txt` | 1 |
| Disponibilité HTTP : 10 × `200` en T0 et en T1 | `evidence/T0-disponibilite/http_status.txt` · `evidence/T1-disponibilite/http_status.txt` | 1–10 · 1–10 |
| SSH par clé `exit_code=0` ; mot de passe `exit_code=255` | `evidence/T1-disponibilite/ssh_key_login.txt` · `ssh_password_refused.txt` | 1 · 2 |
| 0 port publié ; hôte→cible `000` ; analyste→juice `200` | `evidence/T1-cloisonnement/docker_port.txt`, `host_to_target.txt`, `analyst_to_juice.txt` | 1 · 1 · 1 |
| Reproductibilité T1 : 2 ports, 8 366 `filtered` | `evidence/T1-repetition/nmap_tcp_rep.nmap` | 4, 6–7 |
| Lynis complet : 55 → 58, 2 → 1 warning, 53 → 52 suggestions | `docs/lynis_complet.csv` · `evidence/T0-lynis-complet/lynis_full-report.dat` · `evidence/T1-lynis-complet/lynis_full-report.dat` | 2–3 · 175, 278, 357 · 288, 367 |
| Date de référence T1 `2026-12-31T16:56:39Z` | `evidence/T1/collect_date.txt` | 1 |

### 9. Annexes

Fichiers d'état avant/après expurgés : `config/target/*.before` et `*.after`,
`config/annotations_T0.csv`, `config/annotations_T1.csv`, `config/ufw_rules.md`.
Commandes exactes, dates UTC et versions : `parameters.txt` dans chaque dossier de
`evidence/` (`T0`, `T1`, `T0-disponibilite`, `T0-lynis-complet`,
`T0-versions-complementaire`, `T1-cloisonnement`, `T1-disponibilite`,
`T1-lynis-complet`, `T1-repetition`). Figures générées depuis `results/` et `docs/` :
`docs/figures/ports_avant_apres.svg`, `docs/figures/lynis_avant_apres.svg`.
Tests unitaires du comparateur : `tests/test_compare.py` (fixtures synthétiques,
distinctes des preuves de laboratoire).
