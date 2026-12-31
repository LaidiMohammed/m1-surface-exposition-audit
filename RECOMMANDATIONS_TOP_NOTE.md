# Recommandations pour la meilleure note — Projet 7

> Ce fichier complète `GUIDE_NOTE_MAXIMALE.md`. Il répond à une question précise : **qu'est-ce qui distingue un dossier noté au maximum, et comment se démarquer des autres groupes sans rien inventer ?**

---

## 0. Ce qui est réaliste

- **« Première place » ne se garantit pas.** Vous ne savez pas ce que les autres rendent, et la note dépend du correcteur.
- **Ce qui se contrôle :** un dossier que le correcteur peut **vérifier en dix minutes**, dont chaque chiffre renvoie à une preuve, et qui dit honnêtement ce qui n'a pas marché. C'est ce qui sort du lot.
- **Interdit :** copier un dossier d'un autre groupe, inventer une mesure ou un score. Une seule incohérence entre la fiche et `evidence/` peut coûter plus que ce que ces recommandations rapportent.

---

## 1. Fiche technique : viser 2 pages sans faute

La fiche doit couvrir les 8 points du sujet, dans l'ordre du sujet, avec les titres exacts :

1. **Objectif** : une phrase qui cite la comparaison avant/après et la notion d'exposition requise / résiduelle.
2. **Topologie / Environnement** : tableau *conteneur · adresse · rôle · version · ports publiés (0)*. Schéma en `topology/`.
3. **Étapes** : T0 → analyse → priorisation → application → T1 → comparaison → évaluation, une ligne par étape, avec le fichier produit.
4. **Outils / Bibliothèques** : versions exactes (`nmap --version`, `lynis --version`, Python, pandas).
5. **Dataset / Ressources** : les exports T0/T1 (fichiers et tailles), et les références CIS / ANSSI avec la date de consultation.
6. **Livrables** : liste des fichiers avec leur chemin exact dans le dépôt.
7. **Consignes éthiques** : cible unique, RoE, aucun port publié, secrets retirés (à citer `docs/ROE.md`).
8. **FAQ** : 3 questions que le correcteur se pose vraiment (pourquoi `filtered` ≠ arrêt, pourquoi M6/M7 non appliqués, pourquoi `--top-ports 10000`).

Ajouter en pied de page : **date, équipe, lien du dépôt, hash SHA-256 du manifeste de preuves** (voir §2.1).

---

## 2. Ce qui distingue un dossier au maximum

### 2.1 Un manifeste de preuves (le plus efficace)
Créer `evidence/MANIFEST.sha256` avec `sha256sum evidence/T0/* evidence/T1/* results/*.csv`. Le correcteur peut vérifier qu'aucune preuve n'a été modifiée après coup. Mettre la commande dans le README.

### 2.2 Une table de traçabilité chiffre → preuve
Dans le rapport, un tableau de 10 lignes : *affirmation · valeur · fichier · ligne*. Exemple : « 4 ports TCP ouverts en T0 » → `evidence/T0/nmap_tcp.nmap`, ligne `Nmap scan report…`. C'est le point que le correcteur vérifiera en premier.

### 2.3 Un point d'entrée unique reproductible
Ajouter un `Makefile` (ou un `scripts/reproduce.sh`) avec des cibles `make lab`, `make t0`, `make harden`, `make t1`, `make compare`, `make report`. Un correcteur qui relance la chaîne sans lire la doc note le travail.

### 2.4 Une CVE traitée par configuration, pas seulement par version
C'est le cœur de l'analyse « surface » : pour chaque CVE, dire si la **configuration** la rend atteignable (ex. module mp4 de nginx compilé mais non configuré). Le tableau `docs/cve_table.csv` le fait déjà : gardez-le et assurez-vous que chaque score est vérifié sur NVD (voir §4).

### 2.5 Un résultat négatif documenté
Le biais `--top-ports 1000` qui manque Redis est un résultat réel. Le présenter comme tel (« notre premier scan était incomplet, voici pourquoi et voici la correction ») vaut souvent plus qu'un résultat parfait.

### 2.6 Les limites chiffrées
Au lieu de « limites », écrire une liste numérotée : *M6 non appliqué (`/proc/sys` lecture seule) · M7 non appliqué (`CAP_AUDIT_CONTROL` absent) · Nmap ne voit que ce qui répond · Lynis en mode `--quick`*. Un correcteur note la précision.

### 2.7 Une démo de 5 minutes avec un plan B
Enregistrer la démo en vidéo (écran, 5 min) en plus du direct. Si le labo ne démarre pas le jour J, la vidéo sauve la présentation (10 %).

---

## 3. Points de la grille à travailler en priorité

| Critère (poids) | Ce qu'il faut voir en 2 minutes |
|---|---|
| Compréhension (20) | Distinction requise / résiduelle dans chaque ligne, ATT&CK défensif, CVE par configuration |
| Méthodologie (20) | Périmètre écrit (RoE), mêmes paramètres T0/T1, une mesure = une trace |
| Expérimentation (30) | T0/T1 complets, Lynis avant/après, M1–M12 vérifiés, résultats négatifs notés |
| Rapport (20) | 4 à 6 pages, table de traçabilité, recommandations priorisées |
| Présentation (10) | Démo 5–8 min, chaque membre répond aux questions |

---

## 4. Avant de rendre : vérifications obligatoires

- [ ] **Scores CVSS** de `docs/cve_table.csv` vérifiés un par un sur nvd.nist.gov (les trois scores et les plages de versions). Actuellement non confirmés.
- [ ] **Changelog Ubuntu** : `apt changelog openssh-server` (ou le paquet installé) doit montrer le correctif de CVE-2024-6387 que le rapport invoque.
- [ ] **Identifiants ATT&CK** vérifiés sur attack.mitre.org.
- [ ] `git grep` sur les valeurs de secrets : 0 résultat réel.
- [ ] `python -m pytest tests/ -q` vert ; `streamlit run dashboard/app.py` démarre sans appel réseau.
- [ ] `sha256sum -c evidence/MANIFEST.sha256` : tout en `OK`.
- [ ] PDF régénéré après la dernière modification du Markdown ; même chiffres partout.
- [ ] Chaque membre relit la fiche et sait répondre aux 3 questions de la FAQ.

---

## 5. Ce que je ne peux pas faire à votre place

- Vérifier les scores CVSS en direct (NVD n'était pas accessible depuis cette session).
- Savoir ce que rendent les autres groupes.
- Exécuter le labo sur votre machine : les mesures T0/T1 viennent de votre environnement, pas de cette session.

Si vous voulez, je peux écrire le `Makefile` (§2.3) et le manifeste (§2.1) dans le dépôt, à condition de pouvoir les tester sur le labo.
