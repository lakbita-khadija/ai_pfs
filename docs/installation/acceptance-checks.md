# Recette R6 / R8 / R9 — volet plateforme (É3)

> Procédures à exécuter. Les colonnes « Résultat » et « Preuve » restent **vides** tant que le test n'a pas été réellement exécuté : aucun résultat n'est inventé.

Préparation : `docker compose up --build` avec `DEV_SEED_PASSWORD` défini ; créer un événement d'approbation via le Lab (scénario avec outil sensible).

| Id | Procédure | Attendu | Résultat | Preuve |
|---|---|---|---|---|
| R6 | Lab : lancer le scénario à outil sensible protégé → Centre d'approbations → connecté `approver` → Approuver | La simulation passe de AWAITING_APPROVAL à COMPLETED ; journal d'audit contient `APPROVAL_APPROVED` | | |
| R6b | Même chose, Refuser | Statut REJECTED, aucun appel à l'outil, audit `APPROVAL_REJECTED` | | |
| R6c | Laisser expirer une demande (délai configuré) | Statut EXPIRED, approbation ensuite refusée (409) | | |
| R8 | Connecté `analyst`, tenter d'approuver (script ci-dessous) | **403** ; l'interface n'affiche pas les boutons | | |
| R9 | Tenter d'exporter l'audit en CSV avec `analyst` puis `admin` | analyst : 403 ; admin : 200, fichier `text/csv`, cellules `=`/`+`/`-`/`@` préfixées de `'` | | |
| R9b | Vérifier qu'aucun secret ne figure dans la base ni les exports | Aucun secret en clair (valeurs masquées) | | |

## R8 — script de vérification
Voir `scripts/recette_r8_r9.sh` (variables `BASE`, `PASSWORD`). Il se connecte, récupère le jeton CSRF, puis imprime le code HTTP obtenu.

## Contrôles automatisés associés
`mvn test` (RbacCsrfTest, ApprovalDecisionApiTest, AuditExportApiTest, ApiSecurityTest, PermissionMatrixTest), `npm test` (security.test.tsx), CI (`check_openapi.py`, `scan_secrets.py`, `check_frontend_security.py`, `check_compose.py`, `check_no_temp_data.py`).
