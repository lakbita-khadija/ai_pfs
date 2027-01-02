# Refonte visuelle pour la soutenance

Branche : `feat/refonte-visuelle-soutenance`, créée depuis `feat/espace-approbateur`. Rien n'est fusionné dans `main`.

Seul le dossier `frontend/` change (plus ce document). Les modèles IA, les Guards, les seuils, les politiques, le backend, les contrats API, le RBAC et le workflow d'approbation indépendante ne sont pas modifiés.

## Ce qui change

| Zone | Résultat |
| --- | --- |
| Système de design | Palette violette, typographie, espacements, ombres et composants réunis dans `styles/ds.css`, `styles/approvals.css` et `styles/workspace.css`. |
| Menu et en-tête | Menu regroupé, repliable, avec le nombre réel de demandes en attente. Fil d'Ariane, notifications et compte. |
| Vue d'ensemble de l'approbateur | Demandes classées par échéance, activité récente, répartition des décisions, volume sur 7 jours, niveaux de risque. Tout est calculé à partir des données de l'API. |
| Centre d'approbation | Indicateurs compacts, onglets par statut, filtres, temps restant. La décision et l'exécution sont affichées séparément. |
| Panneau de décision | Aperçu exact de l'e-mail, de la réunion ou du fichier, conséquence de l'approbation, parcours Guard A à Guard D, empreinte SHA-256, historique, fenêtre de confirmation. |
| Journal d'audit | Événements lisibles, acteur, décision et résultat technique séparés, événements liés dans le détail. Les restrictions d'accès sont inchangées. |
| AI Agent Workspace | Suivi en quatre étapes construit sur l'état réel du backend, aperçu de l'action, carte de blocage, détails de sécurité. |
| Autres pages | Connexion, surveillance, menaces, analyses et paramètres harmonisés et en français. |

Un élément purement décoratif a été retiré : la scène animée de la page de connexion (`BrandScene.tsx`). Aucune fonctionnalité n'est supprimée.

## Vérifications effectuées

| Vérification | Résultat |
| --- | --- |
| Tests frontend (`npx vitest run`) | 281 réussis sur 281, dans 28 fichiers (263 dans 26 fichiers avant la refonte) |
| `npm run lint` et `tsc --noEmit` | Aucune erreur |
| `vite build` | Réussi, avec un avertissement sur la taille d'un fichier JavaScript |
| `check_frontend_security.py`, `check_no_temp_data.py`, `scan_secrets.py` | Réussis |
| Chromium, parcours complet | Connexion, demande par `analyst`, refus puis approbation par `approver`, exécution suivie jusqu'au bout, accès au Workspace refusé à l'approbateur, navigation au clavier dans le panneau |
| Chromium, six tailles d'écran | 1366×768, 1440×900, 1920×1080, 1024×768, 768×1024 et 390×844 : aucun débordement horizontal de la page |

Non vérifié :

- Les conteneurs Docker et les commandes PowerShell ci-dessous n'ont pas été exécutés, car Docker n'était pas disponible dans l'environnement de travail.
- Les tests du backend et du service IA n'ont pas été relancés, puisqu'aucun de leurs fichiers ne change.
- `check_openapi.py` n'a pas été lancé, car un module Python manquait. Aucun contrat API ne change.
- Gmail, Drive et Agenda réels n'ont pas été utilisés.

### Données visibles sur les captures

Les captures viennent de l'application réelle, reliée à une base de test locale : demandes passées par l'agent et les Guards, avec un LLM de test à réponses fixes et un serveur de messagerie de test, complétées par des lignes d'historique insérées dans cette base. Douze demandes historiques ont été ajoutées après les captures « avant » : les compteurs diffèrent donc entre les deux séries. Aucune de ces données n'est dans le code. La mention « Service dégradé » reflète l'état réel de cet environnement de test.

### Limite connue

Le service IA écrit encore « Approval Center » dans certaines explications. Ce texte vient du backend IA, qui était hors périmètre.

## Lancer la nouvelle version (PowerShell)

La version est installée dans un dossier séparé. Le dossier `C:\Users\a\ai_pfs`, ses modifications locales, son `.env`, ses jetons OAuth et la base PostgreSQL restent en place.

### 1. Récupérer la branche à côté du projet

```powershell
cd C:\Users\a\ai_pfs
git fetch https://github.com/lakbita-khadija/ai_pfs.git feat/refonte-visuelle-soutenance:refonte-soutenance
git worktree add ..\ai_pfs-refonte refonte-soutenance
```

### 2. Choisir une méthode

**Méthode A : remplacer seulement l'interface.** À utiliser si l'application tourne déjà avec le backend de `feat/espace-approbateur`.

```powershell
cd C:\Users\a\ai_pfs-refonte
docker build -t agentshield-frontend-refonte .\frontend
docker stop agentshield-frontend-1
docker run -d --name agentshield-refonte --network agentshield_public -p 3000:8080 --read-only --tmpfs /tmp agentshield-frontend-refonte
```

Ouvrir ensuite http://localhost:3000 et actualiser avec Ctrl+F5.

Pour revenir à l'ancienne interface :

```powershell
docker stop agentshield-refonte
docker start agentshield-frontend-1
```

**Méthode B : démarrer toute la version.** À utiliser si le backend est plus ancien. Le projet Docker porte le même nom (`agentshield`) : la base et les volumes existants sont donc réutilisés. Le backend peut appliquer des migrations à la base, d'où la sauvegarde préalable.

```powershell
docker exec agentshield-postgres-1 sh -c 'pg_dump -U $POSTGRES_USER -d $POSTGRES_DB -Fc -f /tmp/agentshield.dump'
docker cp agentshield-postgres-1:/tmp/agentshield.dump C:\Users\a\agentshield-avant-refonte.dump

cd C:\Users\a\ai_pfs-refonte
Copy-Item ..\ai_pfs\.env .\.env
Copy-Item ..\ai_pfs\local-credentials .\local-credentials -Recurse
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\start-agentshield.ps1 -Mode connected
```

Si le mode habituel n'est pas le mode connecté, remplacer `connected` par `ollama` ou `lab`. Les modifications locales non publiées de `C:\Users\a\ai_pfs` ne font pas partie de cette version.

### 3. Comptes de démonstration

`analyst`, `approver` et `admin`, avec la valeur de `DEV_SEED_PASSWORD` du fichier `.env`. Créer la demande avec `analyst`, puis la décider avec `approver`.

Ne jamais utiliser `docker compose down -v` : cette commande supprime la base.

### 4. Relancer les tests du frontend

```powershell
cd C:\Users\a\ai_pfs-refonte\frontend
npm ci
npx vitest run
npm run lint
npm run build
```

## Fichiers modifiés

### Créés

- `frontend/src/approvals/actionView.ts`
- `frontend/src/approvals/guardPath.ts`
- `frontend/src/approvals/refonte.test.tsx`
- `frontend/src/audit/actions.test.ts`
- `frontend/src/audit/actions.ts`
- `frontend/src/components/approvals/ActionPreview.tsx`
- `frontend/src/components/approvals/DecisionPanel.tsx`
- `frontend/src/components/approvals/GuardPath.tsx`
- `frontend/src/components/approvals/StatusCell.tsx`
- `frontend/src/components/approvals/meta.ts`
- `frontend/src/components/ds/identity.tsx`
- `frontend/src/components/workspace/ApprovalTracker.tsx`
- `frontend/src/styles/approvals.css`
- `frontend/src/styles/workspace.css`

### Modifiés

- `frontend/src/approvals/approvalsStore.ts`
- `frontend/src/components/auth/LoginBrandPanel.tsx`
- `frontend/src/components/auth/LoginForm.tsx`
- `frontend/src/components/auth/SecurityArchitecture.tsx`
- `frontend/src/components/auth/loginSchema.ts`
- `frontend/src/components/ds/charts.tsx`
- `frontend/src/components/ds/index.tsx`
- `frontend/src/components/layout/Header.tsx`
- `frontend/src/components/layout/MainLayout.test.tsx`
- `frontend/src/components/layout/Sidebar.tsx`
- `frontend/src/components/layout/navigation.ts`
- `frontend/src/components/security/EventDrawer.tsx`
- `frontend/src/components/workspace/ApprovalCard.tsx`
- `frontend/src/components/workspace/AutoReplyCard.tsx`
- `frontend/src/components/workspace/CalendarAvailabilityCard.tsx`
- `frontend/src/components/workspace/ChatComposer.tsx`
- `frontend/src/components/workspace/ChatMessage.tsx`
- `frontend/src/components/workspace/ChatPanel.tsx`
- `frontend/src/components/workspace/ConversationSidebar.tsx`
- `frontend/src/components/workspace/DecisionBadge.tsx`
- `frontend/src/components/workspace/DecisionSummary.tsx`
- `frontend/src/components/workspace/ExecutionTimeline.tsx`
- `frontend/src/components/workspace/ExplanationPanel.tsx`
- `frontend/src/components/workspace/GuardChecklist.tsx`
- `frontend/src/components/workspace/GuardStatusCard.tsx`
- `frontend/src/components/workspace/RightPanel.tsx`
- `frontend/src/components/workspace/RunDetails.tsx`
- `frontend/src/components/workspace/SecurityInspector.tsx`
- `frontend/src/components/workspace/SmartInbox.tsx`
- `frontend/src/components/workspace/WorkspaceHeader.tsx`
- `frontend/src/components/workspace/model.ts`
- `frontend/src/format.ts`
- `frontend/src/main.tsx`
- `frontend/src/pages/ApprovalCenter.test.tsx`
- `frontend/src/pages/ApprovalCenter.tsx`
- `frontend/src/pages/ApproverOverview.tsx`
- `frontend/src/pages/AuditTrail.test.tsx`
- `frontend/src/pages/AuditTrail.tsx`
- `frontend/src/pages/DetectionAnalytics.tsx`
- `frontend/src/pages/LiveSecurityMonitor.tsx`
- `frontend/src/pages/LiveWorkspace.test.tsx`
- `frontend/src/pages/LiveWorkspace.tsx`
- `frontend/src/pages/Login.css`
- `frontend/src/pages/Login.test.tsx`
- `frontend/src/pages/Login.tsx`
- `frontend/src/pages/Overview.test.tsx`
- `frontend/src/pages/Overview.tsx`
- `frontend/src/pages/Settings.tsx`
- `frontend/src/pages/ThreatMonitoring.tsx`
- `frontend/src/pages/WorkspaceDesign.test.tsx`
- `frontend/src/styles/ds.css`
- `frontend/src/theme.css`

### Supprimés

- `frontend/src/components/brand/BrandScene.tsx`

