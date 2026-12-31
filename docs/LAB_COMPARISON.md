# Comparatif des environnements envisageables (Projet 7)

Vérifié le 30/12/2026. La fiche Projet 7 (§2) autorise une VM, un serveur local ou un
conteneur exposant plusieurs services.

| Critère | **Conteneur Docker Ubuntu 24.04 (retenu)** | VM Ubuntu Server 24.04 (VirtualBox) | VM Windows Server (évaluation) |
|---|---|---|---|
| Installation | `docker compose up -d --build` (~2 min) | ISO ~2,5 Go + VM 25 Go + VirtualBox 7 | ISO + licence d'évaluation |
| Espace requis | ~1,5 Go (image Ubuntu + couches) | ~30–80 Go (VM + snapshots) | ~40–60 Go |
| Isolation | réseau `p7lab` `internal: true`, 0 port publié | host-only `192.168.56.0/24` | host-only / NAT |
| Lynis | ✅ 3.0.9 installé via apt | ✅ | ❌ outillage différent |
| Nmap (analyste) | ✅ 7.94SVN (cap `NET_RAW`) | ✅ (VM Kali) | ✅ |
| OpenSCAP | partiel (non retenu, Lynis seul justifié) | ✅ | ❌ |
| Retour arrière | `docker compose down/up --build` (T0 figé dans l'image) | snapshots VBox | snapshots |
| Limites | `/proc/sys` lecture seule ; pas de `auditd` (CAP absents) | VM complète, sysctl/auditd applicables | hors référentiels Linux |

**Choix retenu :** conteneur Docker Ubuntu 24.04 sur réseau interne `p7lab`, imposé par
les ressources réelles de la machine (2,8 Go libres au départ, VirtualBox absent) et
permis explicitement par le sujet. Les deux limites noyau (M6 sysctl, M7 auditd) sont
documentées comme **mesures non appliquées**, sans être présentées comme réussies.
