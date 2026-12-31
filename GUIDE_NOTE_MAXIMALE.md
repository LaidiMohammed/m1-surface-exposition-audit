# Guide P7 — Ce qu'il faut faire pour la meilleure note

> Document unique à lire avant la remise. Il dit **quoi faire**, **dans quel ordre**, **quoi vérifier**, et **ce qu'il ne faut pas inventer**.
> Périmètre : Projet 7, *Audit de la surface d'exposition et recommandations de durcissement*. Labo : `p7lab` (Docker, `internal: true`), cibles `p7-target` / `p7-juice`, analyste `p7-analyst`.

---

## 0. Règles d'or (à lire d'abord)

1. **Aucune valeur inventée.** Chaque chiffre du rapport, de la fiche et du tableau de bord doit venir d'un fichier de `evidence/`. Si une mesure n'a pas été faite, elle est marquée `non vérifié` avec la cause.
2. **Aucune exploitation.** Pour les CVE, on établit l'**applicabilité par version** et la **vérification de configuration**, jamais un proof-of-concept. Le P7 porte sur la réduction de surface, pas sur l'attaque.
3. **Cible unique.** Tout scan ne vise que `172.20.0.2` (et `172.20.0.3` seulement si vous le justifiez). Consigner l'adresse dans `docs/ROE.md`.
4. **Une mesure = une trace.** Chaque durcissement a : constat source, commande, test de vérification, retour arrière, et ligne dans `results/mesures_durcissement.csv`.
5. **Vous devez expliquer chaque ligne.** Le correcteur peut poser une question sur n'importe quelle commande, n'importe quel chiffre.

---

## 1. Diagnostic : ce qui vous fait perdre des points aujourd'hui

| # | Faiblesse | Impact sur la note | Action (section) |
|---|---|---|---|
| F1 | Gain Lynis faible (55 → 58) et seulement 5 mesures appliquées | Expérimentation (30) | Ajouter M8–M12 (§5) |
| F2 | Aucune mesure sur les **mises à jour** (`upgradable.txt` existe, rien n'est traité) | Méthodologie, Expérimentation | M8 (§5) |
| F3 | Pas de section **CVE / CVSS** ni d'analyse ATT&CK | Compréhension (20) | §3 et §4 |
| F4 | Fiche technique courte, sans section *Dataset / Ressources*, sans lien dépôt | Rapport (20) | §7 |
| F5 | Juice Shop listé mais non analysé | Compréhension | Justifier son rôle (§2) |
| F6 | `password`/`secret` trouvés dans README, rapport, YAML : vérification non faite | Rendu, éthique | §9 |
| F7 | M6 et M7 non appliqués (limite conteneur) | Présentation | Les présenter comme **limite assumée** + plan VM (§8) |
| F8 | Démo non répétée | Présentation (10) | §10 |

---

## 2. Périmètre et surface : analyse service par service

Remplir `docs/analyse_surface.md` (un tableau, une ligne par service). Colonnes obligatoires : **service, port, interface, besoin fonctionnel, exposition requise / résiduelle, version, CVE applicables (§3), technique ATT&CK défensive (§4), mesure (§5), preuve**.

| Service | Port / interface | Besoin fonctionnel | Classement | Remarque |
|---|---|---|---|---|
| OpenSSH 9.6p1 | 22/tcp, 0.0.0.0 | Administration à distance | **Requise** | Durcie : clé seule, root interdit |
| nginx 1.24.0 | 80/tcp, 0.0.0.0 | Accès HTTP à l'application | **Requise** | Version masquée en T1 |
| Redis 7.0.15 | 6379/tcp (T0) | Aucun dans le scénario | **Résiduelle** → supprimée de l'exposition (loopback) | Sans auth en T0 |
| Python http.server | 8080/tcp (T0) | Aucun | **Résiduelle** → supprimé | Service de test oublié |
| Juice Shop | 3000 sur `p7-juice`, réseau interne | Cible pédagogique voisine | Hors audit de la cible | Justifier : il sert de **témoin** de voisinage, non exploité |

**Phrase clé à mettre dans le rapport (§1 ou §6) :** « Une liste de ports ne suffit pas : chaque port est relié à un besoin fonctionnel, un niveau d'exposition et une mesure. » C'est exactement ce que le sujet demande.

---

## 3. CVE et CVSS : comment les traiter (sans exploitation)

### 3.1 Méthode (à écrire telle quelle dans le rapport)

1. Relever la version exacte sur la cible (`sshd -V`, `nginx -v`, `redis-server --version`, `dpkg -l`). Source : `evidence/T0/versions.txt`.
2. Chercher les CVE **par version** dans NVD (https://nvd.nist.gov) et dans l'avis du fournisseur (Ubuntu USN, Redis security advisories, nginx security advisories).
3. Noter pour chaque CVE : identifiant, CVSS v3.1 (score et sévérité), versions affectées, version corrigée, **applicabilité** (la configuration rend-elle la vulnérabilité atteignable ?).
4. Conclure : `applicable`, `non applicable (raison)`, ou `à confirmer`.
5. **Ne jamais tester une CVE par exploitation.** Seule la vérification de version et de configuration est permise.

### 3.2 Tableau à reprendre (vérifiez chaque score sur NVD avant remise)

> ⚠️ Les scores ci-dessous sont à **vérifier vous-mêmes** sur https://nvd.nist.gov : je n'ai pas pu consulter NVD en direct depuis la session. Une colonne « statut » indique ce qui est sûr et ce qui reste à confirmer.

| Logiciel (version T0) | CVE | Sujet (court) | CVSS v3.1 | Versions affectées / corrigée | Applicabilité au labo | Statut |
|---|---|---|---|---|---|---|
| OpenSSH 9.6p1 | CVE-2024-6387 (« regreSSHion », race condition du gestionnaire SIGALRM) | Exécution de code à distance non authentifiée, conditions particulières | **8.1 (High)** — à confirmer | 8.5p1 à 9.7p1 ; corrigée en 9.8p1 | **Version dans la plage**. Atteignabilité à évaluer : dépend de `LoginGraceTime` et de la configuration distribution. Mesure : mise à jour du paquet (M8) | à confirmer |
| nginx 1.24.0 | CVE-2024-7347 (module mp4) | Lecture mémoire via module mp4 | à confirmer sur NVD | corrigée dans les versions de correctif ultérieures | **Applicable seulement si le module mp4 est chargé et qu'un fichier mp4 est traité.** À vérifier dans `nginx -T` | à confirmer |
| nginx 1.24.0 | Divers CVE de la branche 1.24.x | Plusieurs correctifs de sécurité publiés depuis | à confirmer | voir l'avis Ubuntu/nginx | Mesure : mise à jour du paquet (M8) | à confirmer |
| Redis 7.0.15 | CVE-2023-41056 | Problème de mémoire lié à `redis-cli`/serveur dans certains cas | à confirmer | corrigée dans une version 7.0.x ultérieure | **Applicabilité faible en T1** (Redis n'écoute plus que sur loopback) ; **forte en T0** (`0.0.0.0`, sans auth) | à confirmer |
| Redis 7.0.15 | Exposition sans authentification (problème de **configuration**, pas une CVE) | Accès non authentifié au stockage | Non applicable (configuration) | — | **Critique en T0**, résolu en T1 (M2) | **sûr** |

**Ce qu'il faut écrire dans le rapport :**
- Une CVE n'est pas une preuve : on établit la **version**, puis la **configuration**, puis l'**atteignabilité**.
- La plus grosse part du risque en T0 vient d'une **mauvaise configuration** (Redis sans auth, SSH avec root et mot de passe), pas d'une CVE.
- Les CVE de version se traitent par **mise à jour** (M8), qui est une mesure plus honnête qu'un patch manuel.

---

## 4. Techniques d'attaque (ATT&CK, côté défense)

Pour chaque surface, citer la technique et la **défense** qui la réduit. Pas de procédure d'attaque.

| Surface | Technique MITRE ATT&CK (défensive) | Défense appliquée | Mesure |
|---|---|---|---|
| Découverte de services | T1046 Network Service Discovery | Ports inutiles fermés, pare-feu par défaut | M1, M3 |
| SSH par mot de passe | T1110 Brute Force | Clé seule, `MaxAuthTries 3`, `PermitRootLogin no` | M4, M9 |
| Accès à un stockage sans auth | T1078 / configuration faible | Redis en loopback + protected-mode | M2 |
| Version exposée (nginx) | T1592 Gather Victim Host Information | `server_tokens off` | M5 |
| Application web | T1190 Exploit Public-Facing Application (risque, non testé) | En-têtes, réduction de surface | M5, M10 |
| Paquets vieillissants | T1190 / gestion des correctifs | Mises à jour de sécurité | M8 |

Note : les identifiants ATT&CK sont à confirmer sur https://attack.mitre.org avant remise.

---

## 5. Mesures : liste complète à appliquer

### 5.1 Déjà appliquées (M1 à M5) : à garder, à documenter

Rien à changer. Vérifier seulement que chacune a une preuve T1 (`evidence/T1/`).

### 5.2 À ajouter pour une meilleure expérimentation

Appliquer **une par une**, avec snapshot ou `docker compose` restauration, puis re-collecte T1 (ou T2 si vous gardez T1 figé).

| ID | Mesure | Commande (exemple) | Test de vérification | Retour arrière | Impact |
|---|---|---|---|---|---|
| **M8** | Mises à jour de sécurité des paquets | `apt-get update && apt-get -y --only-upgrade install openssh-server nginx` (paquets concernés seulement) | `apt list --upgradable` avant/après ; `sshd -V` ; `nginx -v` | Restaurer l'ancienne version (dépôt figé) ou documenter | Redémarrage possible du service |
| **M9** | Limitation des tentatives d'authentification SSH | `MaxAuthTries 3`, `LoginGraceTime 30`, ou installer fail2ban (`fail2ban` + jail sshd) | `sshd -T | grep -E "maxauth|logingrace"` | Restaurer `sshd_config.before` | Aucun pour un utilisateur à clé |
| **M10** | Retrait d'un paquet inutile | `apt-get purge avahi-daemon` (si présent) | `ss -tulpen` : port absent | `apt-get install` | Aucun |
| **M11** | Limitation de débit nginx (anti-abus) | `limit_req_zone` + `limit_req` dans `nginx.conf` | `nginx -t` ; `curl -I` répété | Restaurer `nginx.conf.before` | Peut bloquer un client trop rapide |
| **M12** | Droits sur fichiers sensibles | `chmod 600` sur fichiers de clés hôte, `chmod 644` sur `sshd_config` | `stat -c "%a %n" /etc/ssh/*_key` | `chmod` ancien | Aucun |

> **Attention** : chaque ajout doit apparaître dans `mesures_durcissement.csv` avec `verifie=oui` **seulement si le test passe**. Un test échoué se note `non`, avec la cause.

### 5.3 Non appliqués (à présenter comme limite)

| ID | Mesure | Raison | Présentation |
|---|---|---|---|
| M6 | Paramètres noyau (`/proc/sys`) | Lecture seule en conteneur | Limite assumée + réalisable en VM |
| M7 | auditd | `CAP_AUDIT_CONTROL` absent | Idem |

---

## 6. Tests à exécuter (ordre fixe, identiques en T0 et T1)

Ne changez **pas** les paramètres entre T0 et T1. Consignez date, heure UTC et commande dans `evidence/T?/parameters.txt`.

```bash
# Scan de découverte (depuis p7-analyst, cible unique)
nmap -sS -sV --top-ports 10000 -T3 -oA evidence/T1/nmap_tcp 172.20.0.2

# Vérifications locales (sur p7-target, lecture seule)
sshd -T | grep -E "permitrootlogin|passwordauthentication|maxauthtries"
nginx -T | grep -E "server_tokens|add_header"
redis-cli -h 127.0.0.1 CONFIG GET bind          # ou lecture de redis.conf
ufw status verbose
apt list --upgradable
dpkg -l openssh-server nginx redis-server | tail -n +6

# Audit Lynis (même version, même options)
lynis audit system --quick --logfile evidence/T1/lynis.log --report-file evidence/T1/lynis-report.dat

# Vérification d'en-têtes (depuis p7-analyst)
curl -sI http://172.20.0.2/ | head -20
```

**Critère** : chaque ligne du rapport renvoie à un fichier précis de `evidence/`.

---

## 7. Fiche technique et rapport (à compléter)

### 7.1 Fiche (`docs/fiche_technique.md`) : sections à ajouter
- **Dataset / ressources de départ** : « Les jeux de comparaison sont les exports T0/T1 (Nmap XML, Lynis, `sshd -T`, nginx, UFW) ; références CIS Benchmarks et ANSSI (voir rapport §3). »
- **Topologie et interfaces** : une ligne par conteneur, adresse, réseau, ports publiés (= 0).
- **Comptes de test** : lister les comptes (`labadmin`, éventuels comptes de test) et leur statut.
- **Lien dépôt** : `https://github.com/LaidiMohammed/m1-surface-exposition-audit`.
- **Mises à jour** : résumé de `upgradable.txt` avant/après (M8).

### 7.2 Rapport (`docs/rapport_technique.md`, 4 à 6 pages)
Ajouter ou renforcer :
1. **§1 Problématique** : phrase « une liste de ports ne suffit pas » (§2 de ce guide).
2. **§2 État de l'art** : CIS, ANSSI, Lynis, CVSS v3.1, ATT&CK (défensif). Citer les sources avec date de consultation.
3. **§4 Méthodologie** : méthode CVE (§3.1 de ce guide) et règle « une mesure = une trace ».
4. **§5 Résultats** : tableau CVE (§3.2), tableau mesures M1–M12, Lynis avant/après.
5. **§6 Discussion** : ce qui n'est **pas** prouvé (M6, M7, CVE non confirmées), faux positifs Nmap, effet de `--top-ports`.
6. **§7 Recommandations priorisées** : 1) mise à jour, 2) configuration SSH, 3) réseau / pare-feu, 4) journalisation (auditd en VM).

### 7.3 Régénérer le PDF (si le PDF est en retard sur le Markdown)

```bash
pandoc docs/rapport_technique.md -o docs/rapport_technique.pdf --pdf-engine=xelatex -V geometry:margin=2cm -V mainfont="DejaVu Serif"
pandoc docs/fiche_technique.md  -o docs/fiche_technique.pdf  --pdf-engine=xelatex -V geometry:margin=2cm
pdfinfo docs/rapport_technique.pdf | grep Pages     # doit afficher 4 à 6
```

Si `pandoc` ou `xelatex` ne sont pas installés, utiliser l'export du navigateur depuis le Markdown rendu, puis vérifier le nombre de pages.

---

## 8. Limites à présenter (ce qui fait gagner la confiance du correcteur)

- Le conteneur n'a pas les droits noyau ni auditd : **M6 et M7 non appliqués**, marqués comme tels.
- Nmap ne voit que ce qui répond : un port `filtered` n'est pas un service arrêté.
- Un port manqué avec `--top-ports 1000` (Redis) montre un **biais d'échantillonnage** : le noter comme résultat.
- La comparaison T0/T1 porte sur un labo, pas sur un système de production.
- Option à évoquer : rejouer les mêmes mesures sur une VM Ubuntu (VirtualBox), pour appliquer M6 et M7.

---

## 9. Vérifications avant remise (checklist technique)

```bash
# 1. Aucun secret (valeurs, pas les mots du texte)
git grep -nE "(BEGIN [A-Z ]*PRIVATE KEY|requirepass [^ ]+|password[=:] *[^ ]{4,}|token[=:] *[^ ]{8,})" -- ':!*.md'
#   Résultat attendu : aucune ligne. Les mots « PasswordAuthentication », « mot de passe » sont normaux.

# 2. Tests et code
python -m pytest tests/ -q
python -m py_compile src/*.py

# 3. CSV lisibles
python -c "import pandas as pd; [print(f, pd.read_csv(f).shape) for f in ['results/surface_before.csv','results/surface_after.csv','results/comparaison.csv','results/mesures_durcissement.csv']]"

# 4. Tableau de bord : démarre et ne fait aucun appel réseau
streamlit run dashboard/app.py --server.address 127.0.0.1
```

Vérifiez à la main :
- [ ] `docs/ROE.md` : cible unique, aucune adresse publique.
- [ ] Chaque chiffre du rapport se retrouve dans `evidence/` ou `results/`.
- [ ] `results/mesures_durcissement.csv` : M1 à M12, `verifie` cohérent avec les tests.
- [ ] Aucune mesure marquée `oui` sans test réel.
- [ ] Le PDF correspond au Markdown (même date, même chiffres).

---

## 10. Interface (tableau de bord) : ce qui fait la différence

Améliorer `dashboard/app.py` avec :
1. **Onglet Surface** : tableau avant/après par service, couleur selon exposition requise / résiduelle.
2. **Onglet CVE** : table `docs/cve_table.csv` (CVE, CVSS, version, applicabilité, statut), avec le lien NVD de chaque ligne.
3. **Onglet ATT&CK** : tableau technique → défense → mesure.
4. **Onglet Mesures** : état M1 à M12 (appliqué / non appliqué / cause).
5. **Graphique** : ports ouverts T0 vs T1 et indice Lynis (`plotly`).
6. **Pied de page** : date des preuves, versions des outils, mention « aucun appel réseau ».

Critère : chaque nombre affiché vient d'un CSV de `results/`. Pas de valeur codée en dur.

---

## 11. Démonstration (5 à 8 min) : déroulé à répéter

1. Périmètre et ROE (1 min) : `docs/ROE.md`, schéma `topology/topologie.md`, aucun port publié.
2. État T0 (2 min) : `evidence/T0/nmap_tcp.nmap` (4 ports), Lynis 55, `surface_before.csv`.
3. Durcissement en direct (2 min) : une mesure réversible (M5, `curl -I` avant/après), ou M9 (`sshd -T`).
4. Comparaison T1 (2 min) : `evidence/T1/nmap_tcp.nmap` (2 ports), Lynis 58, `comparaison.csv`, tableau de bord.
5. Limites (1 min) : M6/M7, biais `--top-ports`, CVE par version, pas d'exploitation.

**Questions probables et réponses attendues** (chaque membre doit savoir répondre) :
- Pourquoi Nmap dit `filtered` et pas `closed` ? → Un pare-feu bloque la réponse ; le service peut tourner.
- Pourquoi `--top-ports 10000` ? → Redis (6379) n'était pas dans le top 1000 ; biais documenté.
- Pourquoi la CVE de OpenSSH n'est-elle pas « exploitée » ? → Hors périmètre et interdit ; on établit version et configuration.
- Que change M8 sur le score CVSS ? → Il supprime l'applicabilité par version ; à montrer dans `cve_table.csv`.
- Pourquoi le gain Lynis est-il petit ? → Le conteneur limite les contrôles noyau ; le gain réel est sur la surface réseau.

---

## 12. Dépôt : fichiers à ajouter ou mettre à jour

| Fichier | Statut |
|---|---|
| `GUIDE_NOTE_MAXIMALE.md` (ce fichier) | à la racine du dépôt |
| `docs/analyse_surface.md` | à créer (§2) |
| `docs/cve_table.csv` | à créer (§3.2, avec statut) |
| `docs/attack_mapping.md` | à créer (§4) |
| `results/mesures_durcissement.csv` | à compléter (M8 à M12) |
| `evidence/T1/` | à re-collecter après M8 à M12 |
| `docs/fiche_technique.md` et `.pdf` | à compléter (§7.1) |
| `docs/rapport_technique.md` et `.pdf` | à compléter (§7.2, 4 à 6 pages) |
| `dashboard/app.py` | à enrichir (§10) |
| `README.md` | ajouter le lien vers ce guide et les commandes de §6 |

**Commit recommandé :**
```bash
git add -A && git commit -m "P7: CVE/CVSS, ATT&CK, mesures M8-M12, rapport et tableau de bord"
git push
```

---

## 13. Ce que j'ai fait et ce qui reste à faire

- **Fait :** ce guide, à partir du dépôt existant et de recherches publiques (avis Ubuntu, nginx, Redis, OpenSSH).
- **Non fait :** exécution des nouveaux tests, re-collecte T1, régénération du PDF, mise à jour des CSV. Ces étapes demandent le labo Docker sur votre machine.
- **À vérifier avant remise :** tous les scores CVSS (§3.2), les identifiants ATT&CK (§4) et les versions corrigées sur NVD et les avis fournisseurs.

---

## 14. Checklist de la meilleure note

- [ ] Analyse service par service avec besoin fonctionnel et exposition (§2)
- [ ] CVE par version, CVSS vérifié sur NVD, applicabilité argumentée (§3)
- [ ] Techniques ATT&CK défensives et mesures associées (§4)
- [ ] M1 à M12 appliquées ou marquées avec la cause, preuves T1 à jour (§5)
- [ ] Lynis, Nmap et `sshd -T` identiques en T0 et T1 (§6)
- [ ] Fiche complète : dataset, topologie, comptes, lien dépôt (§7.1)
- [ ] Rapport 4 à 6 pages, limites explicites, recommandations priorisées (§7.2)
- [ ] PDF régénéré et vérifié (§7.3)
- [ ] Tableau de bord qui n'affiche que des données de `results/` (§10)
- [ ] Aucun secret, tests verts, dépôt propre (§9)
- [ ] Démo répétée en 5 à 8 min, questions préparées par chaque membre (§11)
