# Topologie du laboratoire P7 (conteneurs Docker isolés)

```text
┌─────────────────────────────────────────────────────────────────────┐
│ Hôte Windows (Docker Desktop 29.9.3) — AUCUN port publié            │
│                                                                     │
│  Réseau Docker interne `p7lab` (driver bridge, internal: true)      │
│  → aucune route vers Internet, aucun accès depuis le réseau hôte    │
│                                                                     │
│   ┌───────────────────────┐      ┌───────────────────────────────┐  │
│   │ p7-analyst            │      │ p7-target (machine auditée)   │  │
│   │ 172.20.0.4            │ ───► │ 172.20.0.2 (target-p7)        │  │
│   │ nmap 7.94SVN          │ Nmap │ Ubuntu 24.04.5 LTS            │  │
│   │ curl, ssh, python3    │      │ T0: 22, 80, 6379, 8080/tcp    │  │
│   └───────────────────────┘      │ T1: 22, 80/tcp (UFW actif)    │  │
│                                  │ Lynis 3.0.9 (audit local)     │  │
│                                  └───────────────────────────────┘  │
│                                                                     │
│   ┌───────────────────────┐                                         │
│   │ p7-juice              │ 172.20.0.3:3000/tcp (service voisin)   │
│   │ OWASP Juice Shop      │ jamais publié sur l'hôte               │
│   └───────────────────────┘                                         │
└─────────────────────────────────────────────────────────────────────┘
```

**Choix de la cible :** un conteneur Ubuntu 24.04 administré par le groupe, exposant
plusieurs services — option explicitement autorisée par la fiche Projet 7 (§2 :
« une machine virtuelle ou un serveur local […] ou un conteneur exposant plusieurs services »).

**Isolation:** `internal: true` sur le réseau `p7lab` garantit l'absence de route vers
Internet et l'absence de publication de ports sur l'hôte Windows. Tous les scans Nmap
ciblent uniquement `172.20.0.2` (`p7-target`) ; `172.20.0.3` (`p7-juice`) est relevé à
titre de service voisin, sans exploitation.

**Sauvegarde / retour arrière :** avant chaque mesure, copie du fichier de configuration
dans `config/target/*.before` et possibilité de `docker compose down` + `up --build`
pour revenir à l'état T0 reproductible (l'image `p7-target` conserve la configuration T0).
