# AgentShield AI — Refonte premium et finalisation

Branche : `feat/premium-dashboard-finalization`, partie de `feat/finalisation-stabilisation` (tête de la PR #13, qui contient déjà `feat/workspace-chat-experience`). C'était l'intégration la plus récente au moment du départ.

Tout ce qui existait reste en place : le Workspace (blocs de rédaction, import de documents, titres IA, approbations), les 4 Guards, le DLP, le détecteur de phishing, Gmail/Drive/Agenda, les correctifs CORS/nginx et les tests existants.

## 1. Audit de départ

| Constat | Gravité | Traitement |
|---|---|---|
| Le Live Monitor lisait `/api/audit/events` (ANALYST/ADMIN seulement) alors que le menu l'affichait à tous les rôles : 403 pour un approbateur. | Haute | Le monitor lit `/api/security/events`, ouvert à tous les rôles connectés. |
| La page « Audit » n'était qu'une projection des événements de sécurité. Il n'existait aucun journal des actions humaines. | Haute | Nouvelle table `audit_log` en ajout seul : un trigger interdit UPDATE et DELETE. |
| La Vue d'ensemble comptait des événements bruts et non des requêtes. Elle incluait les simulations, et son total pouvait être nul. | Haute | Agrégation côté serveur (`/api/dashboard/summary`), définitions explicites, simulations exclues par défaut. |
| Les verdicts phishing n'étaient jamais persistés. | Moyenne | Le verdict est écrit comme événement (`attack_type = phishing`). |
| Les Paramètres n'affichaient aucun état d'intégration. | Moyenne | Nouvel onglet Intégrations : « Connecté » uniquement après une sonde en lecture réussie. |
| `/internal/metrics` cassait sur un fichier de résultats mal formé (`dlp_person_20261210.json`). | Moyenne | Chargeur tolérant : le fichier rejeté est listé avec sa raison. |
| Le menu montrait des pages qui renvoyaient ensuite 403. | Moyenne | Chaque entrée du menu et chaque route exigent une permission, avec la même matrice que le backend. |
| `AGENT_CONNECTED_ALLOWED_USER`, cité dans le brief, n'existe pas dans le code. | Info | Les restrictions réelles sont `AGENT_SEND_ALLOWLIST`, l'approbation humaine et les rôles. Rien n'a été inventé. |
| `frontend/tsconfig.tsbuildinfo` est suivi par git. | Faible | Laissé tel quel pour ne pas toucher à l'historique d'équipe. À ajouter au `.gitignore`. |

## 2. Matrice frontend / backend

| Page | Endpoints | Rôles | État |
|---|---|---|---|
| Vue d'ensemble | `/api/dashboard/summary`, `/api/health`, `/api/system/integrations` | tous | Fonctionnelle (données réelles, variation affichée seulement si calculable) |
| Workspace | `/api/workspace/*`, `/api/approvals` | tous | Fonctionnelle. Refuse un LLM simulé (503, tracé dans l'audit). |
| Live Security Monitor | `/api/security/events` (polling 5 s, pause, backoff) | tous | Fonctionnelle. Présentée comme un rafraîchissement périodique, pas comme du streaming. |
| Menaces & incidents | `/api/security/events?threatsOnly`, `/api/security/events/{id}/related`, `/api/incidents*` | tous en lecture ; gestion pour ANALYST et ADMIN | Fonctionnelle. Détection et incident restent distincts. |
| Centre d'approbation | `/api/approvals`, `/stats`, `/{id}/history`, approve/reject | APPROVER, ADMIN | Fonctionnelle. Le succès n'est affiché qu'après le `executionStatus` réel de l'outil. |
| Journal d'audit | `/api/audit/log`, `/api/audit/log/export` | ANALYST, ADMIN ; export ADMIN | Fonctionnelle, en lecture seule. L'export CSV est neutralisé contre l'injection de formules et masqué par le DLP. |
| Analyse de détection | `/api/analytics/*`, `/internal/metrics` (via le backend) | tous | Partielle : la section expérimentale dépend des fichiers de résultats présents. Guard C n'a aucun résultat mesuré et l'affiche. |
| Paramètres | `/api/auth/me`, `/api/system/integrations`, `/check` | tous ; vérification pour ANALYST et ADMIN | Fonctionnelle. Les secrets et les prompts système sont masqués. Aucun paramètre sensible n'est modifiable. |
| Attack Simulation Lab | — | — | **Supprimée** : `/lab` affiche « Page introuvable ». |

Ce qui a été supprimé ou conservé lors du retrait du Lab :

- **Supprimés côté frontend :**
  - la page, ses mocks et `VITE_SIMULATION_MOCK` ;
  - `scripts/gen_lab_mocks.py` et son test de synchronisation, qui ne servaient qu'aux mocks.
- **Conservés :**
  - `POST /api/simulations/run`, les jeux de données, les scripts d'évaluation et les tests des Guards ;
  - la colonne `source = simulation`, qui permet d'exclure les simulations des KPI.

## 3. Nouveaux endpoints

Backend public (OpenAPI : `docs/contract/openapi-public.yaml`, avec `x-roles` vérifié par `PermissionMatrixTest`) :

- **Tableau de bord :** `GET /api/dashboard/summary`
- **Événements :** `GET /api/security/events/{id}/related`, plus les filtres `search`, `source` et `threatsOnly` sur `/api/security/events`
- **Incidents :**
  - `GET/POST /api/incidents`
  - `GET /api/incidents/{id}`
  - `POST /api/incidents/{id}/status`
  - `POST /api/incidents/{id}/notes`
- **Approbations :** `GET /api/approvals/stats`, `GET /api/approvals/{id}/history`
- **Audit :** `GET /api/audit/log`, `GET /api/audit/log/export` (ADMIN)
- **Intégrations :** `GET /api/system/integrations`, `POST /api/system/integrations/check`

Service IA interne (`X-AI-Service-Key` requis) : `GET /internal/integrations`.

Base de données : migration Flyway `V5__audit_log_incidents_event_details.sql`. Elle **ajoute** des tables et des colonnes nullables et ne supprime aucune donnée.

## 4. Fichiers modifiés

117 fichiers par rapport à la base. Les principaux :

- **Backend :**
  - `analytics/DashboardController`, `auditlog/*`, `incidents/IncidentController`, `auth/Permissions` ;
  - les contrôleurs approvals, events et system ;
  - `WorkspaceController` (trace des échecs) ;
  - la migration V5, `PremiumDashboardApiTest`.
- **Service IA :** `api/integrations.py`, `evaluation/reports.py`, `evaluation/results.py`, `api/health.py`, `agent/hooks.py`.
- **Frontend :**
  - design system : `styles/ds.css`, `components/ds/*` ;
  - navigation : `navigation.ts`, `Sidebar`, `Header`, `MainLayout`, `auth/RequirePermission` ;
  - les 8 pages ;
  - `permissions.ts`, `lib/dataVersion.ts`, `hooks.ts` (`usePolling`) ;
  - les tests.
- **Docs et configuration :** `README.md`, `docs/remise-en-route.md`, `docs/INVENTAIRE_DONNEES_TEMPORAIRES.md`, `docker-compose.yml` (retrait de `VITE_SIMULATION_MOCK`).

## 5. Résultats de tests (mesurés le 13/12/2026)

| Suite | Résultat | Nature |
|---|---|---|
| Frontend vitest | 195 / 195 tests, 19 fichiers ; `tsc -b`, `eslint` et `vite build` propres | Composants avec API **mockée** |
| Backend `mvn test` | 192 exécutés, 0 échec, 2 ignorés (`RealAiServiceE2ETest`, qui nécessite un service IA réel) | Unitaires + intégration **Testcontainers** (PostgreSQL réel, Flyway V1→V5) |
| Service IA pytest | 1142 réussis, 1 xfail attendu | Unitaires |
| Pile locale réelle | PostgreSQL + service IA + backend + Vite, parcours manuel des 8 pages avec 3 rôles | Intégration réelle **sans** LLM ni Google : voir les limites |

Les tests mockés ne prouvent pas l'intégration réelle. Celle-ci a été vérifiée sur la pile locale, mais seulement pour les Guards, les événements, les incidents, les approbations et l'audit.

## 6. Captures d'écran

Les captures viennent de la pile locale réelle, alimentée par 10 scénarios de simulation (`source = simulation`).

![Connexion](images/finalisation/01-login.png)
![Vue d'ensemble](images/finalisation/02-vue-ensemble.png)
![Live Security Monitor](images/finalisation/03-live-security-monitor.png)
![Détail d'un événement](images/finalisation/04-monitor-detail.png)
![Menaces et incidents](images/finalisation/05-threats-incidents.png)
![Détail d'incident](images/finalisation/06-incident-detail.png)
![Centre d'approbation](images/finalisation/07-approval-center.png)
![Détail d'approbation](images/finalisation/08-approval-detail.png)
![Journal d'audit](images/finalisation/09-journal-audit.png)
![Analyse de détection](images/finalisation/10-detection-analytics.png)
![Paramètres, intégrations](images/finalisation/11-parametres-integrations.png)
![Paramètres, IA](images/finalisation/12-parametres-ia.png)
![Workspace](images/finalisation/13-workspace.png)
![Lab supprimé](images/finalisation/14-lab-supprime.png)
![Navigation approbateur](images/finalisation/15-approbateur-navigation.png)
![Mobile, vue d'ensemble](images/finalisation/16-mobile-vue-ensemble.png)
![Mobile, menu](images/finalisation/17-mobile-menu.png)

## 7. Limites connues

- **Aucun vrai LLM ni compte Google dans cet environnement.**
  - Le Workspace répond 503 « Execution unavailable » tant qu'Ollama n'est pas lancé. C'est voulu : aucune simulation ne remplace un outil indisponible.
  - Gmail, Drive et Agenda apparaissent « Non vérifié » tant que les jetons OAuth ne sont pas fournis.
- **Guards A, B et D :** ils apparaissent dégradés localement quand les modèles ML ne sont pas chargés.
- **Analyse expérimentale :** elle n'affiche que les fichiers de résultats présents. Guard C n'a aucun résultat mesuré, et la page l'indique.
- **Taille du bundle :** le bundle Vite pèse environ 1 Mo, ce qui déclenche un avertissement de taille de chunk. Le découpage par route reste à faire.
- **Rôle du frontend :** il masque les pages non autorisées, mais **le backend reste l'autorité finale**, avec `@PreAuthorize` sur chaque endpoint.

## 8. Commandes (Git Bash)

```bash
git fetch origin
git switch feat/premium-dashboard-finalization
git pull

# Reconstruire uniquement les images concernées
docker compose build backend frontend
docker compose up -d backend frontend
docker compose restart ai-service      # code Python modifié, aucune nouvelle dépendance

docker compose logs backend | grep -i "migrat"   # attendu : schema now at version v5
```

Ne supprimez aucun volume (`down -v` est interdit) : la migration V5 s'applique sur les données existantes. Il n'y a aucune nouvelle variable d'environnement. Le détail est dans `docs/remise-en-route.md`.

## 9. Procédure de démo pour le jury (environ 10 minutes)

1. **Connexion en analyste.** Ouvrir la Vue d'ensemble et expliquer les définitions affichées (requête, décision finale, menace) et l'exclusion des simulations.
2. **Workspace, avec Ollama lancé.** Envoyer une demande normale (ALLOW), puis une injection directe (BLOCK). Sans Ollama, montrer le refus explicite, qui est un comportement voulu.
3. **Live Security Monitor.** Montrer les nouveaux événements, mettre en pause, ouvrir le détail (extrait masqué par le DLP, événements liés).
4. **Menaces & incidents.** Ouvrir un incident depuis une détection, ajouter une note, changer son statut.
5. **Journal d'audit.** Retrouver la création de l'incident et rappeler qu'aucune ligne n'est modifiable.
6. **Connexion en approbateur.** Le menu change. Dans le Centre d'approbation, ouvrir le détail (contenu exact, conséquence) et rejeter ou approuver. Le message de succès n'arrive qu'après la réponse de l'outil.
7. **Analyse de détection.** Montrer la séparation entre statistiques opérationnelles et résultats expérimentaux, la provenance de chaque chiffre et Guard C « Aucun résultat mesuré ».
8. **Paramètres > Intégrations.** Lancer une vérification. « Connecté » n'apparaît qu'après une sonde réussie.
9. **Adresse `/lab`.** Elle affiche « Page introuvable », alors que les jeux de données et les tests des Guards restent dans le dépôt.

## 10. Checklist finale

- [x] Lab supprimé sans lien cassé ; jeux de données, évaluations et tests conservés
- [x] Design system mauve, couleurs de décision, icônes Lucide, 4 groupes de navigation
- [x] Menu et routes filtrés par rôle ; backend autoritaire
- [x] KPI réels, aucune métrique inventée, variation seulement si calculable
- [x] Monitor en polling contrôlé avec pause
- [x] Détections et incidents distincts
- [x] Approbations : succès après confirmation réelle, liées au contenu exact
- [x] Audit en ajout seul, lecture seule, export ADMIN neutralisé et masqué par le DLP
- [x] Analytics : opérationnel séparé de l'expérimental, provenance, aucun F1 calculé à partir des blocages
- [x] Paramètres : statut réel des intégrations, aucun secret ni prompt affiché
- [x] Flyway V5 non destructive
- [x] Workspace : aucun résultat simulé à la place d'un outil indisponible
- [x] Tests frontend, backend et IA au vert ; `remise-en-route.md` à jour
- [ ] Démo avec Ollama et un compte Google réels sur la machine de l'équipe
- [ ] Découpage du bundle (code splitting)
