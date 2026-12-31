# Règles d'Engagement (RoE) — Projet 7

**Étudiant :** Laidi Mohammed (monôme, travail individuel) · **Encadrant :** équipe
pédagogique M1 Sécurité Informatique, Université Oran 1 · **Fenêtre :** 30–31/12/2026.

| Élément | Valeur |
|---|---|
| Cible auditée | `p7-target` (`172.20.0.2` sur `p7lab`, Ubuntu 24.04.5 LTS) |
| Poste d'analyse | `p7-analyst` (`172.20.0.4` sur `p7lab`) |
| Service voisin relevé | `p7-juice` (`172.20.0.3:3000`, OWASP Juice Shop, sans exploitation) |
| Réseau | Docker `p7lab`, `internal: true` : aucune route vers Internet, **aucun port publié sur l'hôte** |
| Opérations permises | inventaire lecture seule (`collect_state.sh`), Nmap `-sS -sV --top-ports 10000 -T3` sur `172.20.0.2`, Lynis local, modifications de configuration sur `p7-target` |
| Opérations exclues | toute adresse hors `p7lab`, scan agressif (`-T5`), force brute, exploitation des vulnérabilités de Juice Shop, données réelles |
| Charge | 1 scan Nmap T0 + 1 scan T1 (mêmes paramètres), 1 audit Lynis T0 + 1 T1 |
| Sauvegarde | `config/target/*.before` avant chaque modification ; `docker compose down && up --build` restaure T0 |
| Conditions d'arrêt | perte d'accès SSH/HTTP depuis `p7-analyst` ; comportement inattendu de la cible |
| Conservation des preuves | `evidence/T0/` et `evidence/T1/` (sorties brutes horodatées), secrets retirés avant dépôt |

**Déclaration :** toutes les opérations ont ciblé uniquement le laboratoire conteneurisé
isolé. Aucun scan ni modification hors de `p7lab`. Aucun mot de passe, jeton ou clé privée
n'est présent dans le dépôt (`P7_LAB_PASSWORD` est fourni par `.env`, ignoré par Git ;
la clé SSH éphémère reste dans `p7-analyst` et n'est jamais exportée).
