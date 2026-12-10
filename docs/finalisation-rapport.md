# AgentShield AI — Rapport de finalisation et de stabilisation

Branche : `feat/finalisation-stabilisation` (depuis `integration/chat-guard-d`, qui contient déjà la refonte du chat et le Guard D renforcé).
Date : 10 décembre 2026.

## 1. Résumé

Le workflow d'envoi d'un brouillon passait par une phrase en langage naturel renvoyée au LLM et à Guard A. C'est la cause commune des trois symptômes signalés : l'adresse inventée ou masquée (`s***@example.com`), le message « Action refusée : confirmation requise… aucune approbation n'est en attente » et le bloc « Demande d'envoi transmise » affiché sans qu'aucune approbation n'existe. L'envoi est désormais une action structurée : arguments exacts, destinataire validé, approbation liée à l'utilisateur, à la conversation, au run et au contenu, et statut d'exécution réel distinct de la décision humaine.

## 2. Problèmes réels constatés et causes racines

| # | Symptôme | Cause racine |
|---|----------|--------------|
| 1 | Destinataire `s***@example.com` affiché puis transmis | Le LLM remplissait `destinataire` lui-même ; Guard D masquait ensuite l'e-mail dans la réponse finale ; les regex (IA et backend) acceptaient `*` ; le bouton Envoyer restait actif. |
| 2 | « Action refusée : confirmation requise » sans approbation en attente | Le bouton Envoyer reformulait le brouillon en phrase « Envoie un e-mail à … ». Cette phrase repassait par Guard A (score parfois dans la zone de revue → CONFIRM d'entrée de type « message », jamais converti en approbation) puis par le LLM (réinterprétation des arguments). |
| 3 | « Destinataire explicite requis » alors que l'adresse était saisie | Le SANITIZE de Guard D sur les arguments d'outil remplaçait tous les arguments par une copie entièrement masquée (e-mails et personnes compris). |
| 4 | Statuts incohérents entre Workspace, Approval Center et audit | L'approbation n'était liée ni à l'utilisateur ni à la conversation ni au run ; « Approuvé » valait « envoyé » ; l'état « Envoi demandé » du brouillon était purement local au navigateur ; l'analyste ne voyait pas le statut de sa demande. |
| 5 | « Rédige » détecté comme [PERSONNE] | spaCy fr étiquette PER des impératifs capitalisés en début de phrase. |
| 6 | `**Problème constaté**` affiché brut | Les corps de brouillon étaient rendus en texte brut. |
| 7 | Login 403 sur http://localhost:3000 | `CORS_ALLOWED_ORIGINS` de `.env.example` ne listait que 5173 et nginx transmettait `Host` sans le port. |

## 3. Corrections

### P0 — Workflow d'envoi et d'approbation
- **Nouvelle route interne** `POST /internal/actions/prepare` (ai-service) : valide les arguments (`send_email`, `create_draft`), refuse sujet ou corps vides et les retours à la ligne dans le sujet, applique Guards C et D et le moteur de décision **sans LLM ni Guard A**, puis suspend l'action exacte dans le PendingStore (empreinte SHA-256 des arguments, usage unique, TTL). Un BLOCK reste un BLOCK : aucune transformation en CONFIRM. Si une garde réécrit le destinataire, l'action est bloquée.
- **Destinataires** : un destinataire n'est retenu que si l'utilisateur l'a saisi en entier dans son message ; les adresses contenant ou jouxtant `*` sont rejetées partout (composition, outils, graph, backend, frontend). Jamais de reconstruction d'une adresse masquée.
- **Guard D sur les arguments** : seuls les types listés dans `output.mask_patterns` de la politique sont masqués ; le destinataire n'est plus détruit. Les secrets restent masqués (test dédié).
- **Backend, migration V4** : `requested_by`, `conversation_id`, `run_id`, `execution_status` (NOT_STARTED, EXECUTING, EXECUTED, FAILED, BLOCKED), `execution_detail`, `executed_at`, statut CANCELLED, index unique d'une seule approbation PENDING par run.
- **Décision** : passage atomique en EXECUTING (409 si déjà en cours : pas de double envoi), puis enregistrement du résultat réel de l'outil. Une erreur réseau remet l'approbation en PENDING ; un refus de reprise est enregistré FAILED et n'est jamais rejoué.
- **Envoi d'un brouillon** : `POST /api/workspace/conversations/{id}/runs/{runId}/composition/send {to, version}`. Idempotent pour le même destinataire, 409 si la version est périmée, toute modification du brouillon annule l'approbation en attente. Audit dans `events`.
- **Statut visible par le demandeur** : `GET /api/workspace/approvals/{id}` (404 pour un autre utilisateur). L'historique expose un statut unique : En attente d'approbation, Expiré, Refusé, Annulé, Exécution en cours, Envoyé, Échec, Bloqué. Le succès n'est affiché qu'après le résultat réel.
- **TTL** : PendingStore 1920 s, backend 30 min, donc l'approbation backend expire toujours en premier.

### P1
- **Guard D, sonde de casse** : pour un premier mot capitalisé en début de phrase, spaCy est relancé sur la phrase avec l'initiale en minuscule. Le mot n'est retiré que s'il a une preuve grammaticale (verbe dont le lemme diffère de la forme, ou mot outil). Aucune liste d'exceptions. Les noms réels (« Mohamed Alaoui », « Hamza Tazi ») restent détectés en entier.
- **Brouillons** : le format interne (`type:`, `destinataire:`, `objet:`, `---`) n'est jamais affiché, même sans bloc de code ; nouveaux types rapport et résumé ; Markdown rendu pour compte rendu, rapport, résumé et document ; versions et révisions complètes.
- **Titres IA** : générés de façon asynchrone après le premier run terminé, sans outils, avec contrôle Guard A avant l'appel et Guard D sur la sortie, nettoyage (une ligne, 8 mots, 50 caractères, pas d'URL, d'e-mail ni de numéro), repli sur le titre automatique. Un renommage manuel n'est jamais écrasé (`title_source`).
- **Conversations** : badges ALLOW/BLOCK retirés de la liste ; « Supprimer » avec confirmation.
- **Rédaction** : règles d'écriture dans les prompts système (grammaire, formules neutres, pas de « Cher équipe » ni de compétences inventées, respect du format et de la longueur, Markdown quand il aide).
- **UX** : défilement automatique seulement si l'utilisateur est déjà en bas de la conversation ; statut d'exécution dans l'Approval Center et la carte d'approbation.

### Infra
- `frontend/nginx.conf` : `proxy_set_header Host $http_host` et `X-Forwarded-Host`.
- `.env.example` : `CORS_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173`.

## 4. Fichiers modifiés

- ai-service : `app/agent/{approvals,composition,graph,hooks,service,tools,titles}.py`, `app/api/approvals.py`, `app/main.py`, `app/guards/output_guard.py`, `evaluation/dlp_person_eval.py`, `evaluation/data/dlp_person/cases.jsonl`, `evaluation/results/dlp_person_20261210.json`, `tests/test_finalisation_workflow.py`.
- backend : `approvals/*` (dont `ExecutionStatus` nouveau), `integration/AiServiceClient.java`, `integration/ActionRejectedException.java` (nouveau), `workspace/WorkspaceController.java`, `workspace/ConversationTitleGenerator.java` (nouveau), `db/migration/V4__approval_lifecycle_and_titles.sql`, tests `ApprovalDecisionApiTest`, `FlywayMigrationTest`, `WorkspaceDraftSendApiTest` (nouveau).
- frontend : `DraftBlock`, `ChatMessage`, `ChatPanel`, `ConversationSidebar`, `ApprovalCard`, `model.ts`, `types.ts`, `useWorkspace`, `ApprovalCenter`, `LiveWorkspace`, `StatusBadge`, `approvalsStore`, `workspaceDocuments.service`, CSS et tests associés.
- infra et docs : `frontend/nginx.conf`, `.env.example`, `docker-compose.connected.yml`, `docs/contract/openapi-internal.yaml`.

## 5. Tests ajoutés et résultats réels (exécutés dans le conteneur cloud)

| Suite | Commande | Résultat |
|-------|----------|----------|
| ai-service | `pytest -o addopts="" -W ignore` | 1133 réussis, 1 xfail attendu, 0 échec |
| ai-service lint | `ruff check .` | propre |
| backend | `mvn test` (Testcontainers postgres:16-alpine) | 183 tests, 0 échec, 0 erreur, 2 ignorés |
| frontend | `npm test` (vitest) | 25 fichiers, 281 tests réussis |
| frontend | `npx tsc -b`, `npx eslint .`, `npm run build` | propres (avertissement de taille de chunk seulement) |

Nouveaux tests : 25 tests Python (`test_finalisation_workflow.py` : suspension exacte sans LLM, reprise unique, contenu modifié → conflit, double reprise → conflit, destinataires invalides, masqués ou multiples, injection d'en-tête, canary → BLOCK, secret masqué mais destinataire intact, API 200/422/401, sonde de casse, titres) ; 3 tests backend d'envoi de brouillon et 1 test du résultat d'exécution réel ; tests frontend du brouillon, du destinataire et des statuts.

**Tous ces tests sont simulés** (LLM factice, outils simulés). Aucun envoi Gmail réel, aucun appel Drive ou Calendar et aucun appel à Ollama qwen2.5:7b n'ont été faits.

### Évaluation indépendante de Guard D (entités PERSONNE)
Corpus de 66 phrases écrites à la main (FR, EN, arabe, darija), sans lien avec les regex des recognizers. `python -m evaluation.dlp_person_eval`.

| Mesure | Avant | Après |
|--------|-------|-------|
| Précision | 0,750 | 0,840 |
| Rappel | 0,875 | 0,875 |
| F1 | 0,808 | 0,857 |
| Taux de faux positifs | 0,167 | 0,095 |
| Taux de faux négatifs | 0,125 | 0,125 |
| Fuites résiduelles | 3 | 3 |
| Latence moyenne / p95 | ~5,3 ms / ~8,8 ms | identique |
| Chargement modèles / RSS max | ~6 s / ~1,1 Go | identique |

Tous les faux positifs sur les impératifs FR/EN (Rédige, Résume, Explique, Analyse, Présente, Envoie, Consulte, Compare, Traduis, Reformule, Corrige, Write, Summarize…) ont disparu. Les erreurs restantes sont « Salut Imane » (faux négatif préexistant) et l'arabe et la darija, que les modèles spaCy fr et en ne savent pas traiter.

## 6. Problèmes restants
- Arabe et darija : détection des noms insuffisante. Piste : activer GLiNER (déjà prévu en option) et l'évaluer sur le même corpus.
- Le PendingStore de l'ai-service est en mémoire : un redémarrage de l'ai-service avec une approbation en attente donne un échec propre (FAILED) à l'approbation, sans envoi.
- Non testé ici : Gmail, Drive et Calendar réels, qualité de rédaction de qwen2.5:7b, pile Docker complète, GLiNER.
- `docker-compose.models-local.yml` n'existe pas dans le dépôt (fichier local) et `LISEZMOI.md` n'a pas été fourni : non vérifiés.
- Le build du frontend signale un chunk de plus de 500 ko (optimisation future par découpage).

## 7. Lancement local (Git Bash, Windows)

Aucune commande ci-dessous ne supprime de volume, la base PostgreSQL, les tokens OAuth ou les modèles.

```bash
cd ~/ai_pfs-final
git fetch origin
git switch feat/finalisation-stabilisation
git pull

# Vérifier .env (ne pas l'écraser) : ces deux lignes doivent y figurer
grep -E '^(CORS_ALLOWED_ORIGINS|OLLAMA_LLM_MODEL)=' .env
# Sinon les ajouter :
#   CORS_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
#   OLLAMA_LLM_MODEL=qwen2.5:7b

F="-f docker-compose.yml -f docker-compose.ollama.yml -f docker-compose.real-tools.yml -f docker-compose.connected.yml -f docker-compose.local-dev.yml"

# Reconstruire uniquement backend et frontend (l'ai-service est monté en lecture seule par local-dev)
docker compose -p agentshield $F build backend frontend
docker compose -p agentshield $F up -d
docker compose -p agentshield $F restart ai-service

# La migration Flyway V4 s'applique au démarrage du backend
docker compose -p agentshield $F logs backend | grep -i -E "flyway|migrat" | tail -5
docker compose -p agentshield $F ps
```

Si vous n'utilisez pas `docker-compose.local-dev.yml`, ajoutez `ai-service` à la commande `build` (long : l'image réentraîne les classifieurs).

## 8. Validation

```bash
cd ai-service && python -m pytest -o addopts="" -q && ruff check . && python -m evaluation.dlp_person_eval
cd ../backend && mvn test          # Maven installé et Docker requis (Testcontainers)
cd ../frontend && npm ci && npm test && npx tsc -b && npx eslint . && npm run build
```

## 9. Procédure de démo
1. Ouvrir http://localhost:3000 et se connecter en `analyst` (mot de passe `DEV_SEED_PASSWORD`).
2. Écrire « Rédige un e-mail à l'équipe pour annoncer la réunion de lundi ». Attendu : brouillon propre, sans en-tête interne, pas de [PERSONNE] sur « Rédige », champ À vide et bouton Envoyer désactivé.
3. Saisir une adresse de test autorisée dans le champ À (renseignez-la dans `AGENT_SEND_ALLOWLIST` du `.env` pour restreindre l'envoi réel à cette adresse). Envoyer → « En attente d'approbation ». Un second clic ne crée pas de seconde approbation.
4. Modifier le corps : l'approbation en attente est annulée, il faut renvoyer.
5. Se connecter en `approver` dans une autre fenêtre : l'Approval Center affiche le demandeur, les arguments exacts et le statut d'exécution. Refuser une première demande : côté analyste, « Refusé ».
6. Renvoyer puis approuver : « Exécution en cours » puis « Envoyé » seulement si Gmail a vraiment confirmé l'envoi ; sinon « Échec » ou « Bloqué » avec le motif.
7. Essayer une adresse masquée (`s***@example.com`) : refusée par le champ, et par le backend si on la force.
8. Renommer une conversation : le titre IA ne l'écrase plus.

L'étape 6 envoie un vrai e-mail en mode connecté : à faire uniquement avec un compte et un destinataire de test autorisés.

## 10. Rapport de sécurité synthétique
- Aucune garde contournée, aucun BLOCK transformé en CONFIRM, aucune autorisation générale ajoutée. La nouvelle route ne saute que Guard A, qui sert au texte libre de l'utilisateur ; les arguments structurés passent par Guards C et D et par le moteur de décision.
- Approbation liée à l'utilisateur, à la conversation, au run, à l'outil et à l'empreinte des arguments exacts ; contenu modifié → approbation annulée ; reprise à usage unique ; verrou EXECUTING contre le double envoi ; expiration côté backend avant l'ai-service.
- Les permissions de l'approbateur restent vérifiées par le rôle existant ; le demandeur ne voit que ses propres demandes.
- Aucune adresse inventée ni reconstruite ; adresses masquées refusées à chaque couche.
- Titres IA : pas d'outils, entrée filtrée par Guard A, sortie par Guard D et nettoyée.
- Aucun secret ajouté au dépôt ; aucune nouvelle dépendance.

## 11. Checklist de livraison
- [x] Workflow CONFIRM cohérent et statut réel d'exécution
- [x] Destinataires fiables et modifiables
- [x] Idempotence, double clic, expiration, invalidation sur modification
- [x] Faux positifs PERSONNE sur les impératifs, avec évaluation avant/après
- [x] Format interne masqué, Markdown rendu, types rapport et résumé
- [x] Titres IA, renommage protégé, suppression confirmée, badges retirés
- [x] Correctif CORS / nginx du login
- [x] Tests ai-service, backend et frontend verts
- [ ] Test d'intégration réel Gmail / Drive / Calendar (à faire en local avec un compte de test)
- [ ] Évaluation de qwen2.5:7b sur la qualité de rédaction
- [ ] GLiNER pour l'arabe et la darija

## 12. Commits
1. `fix(ai-service)` : envoi structuré des brouillons, destinataires explicites, DLP ciblée sur les arguments
2. `fix(guard-d)` : sonde de casse et évaluation indépendante
3. `feat(ai-service)` : titres IA et règles de rédaction
4. `feat(backend)` : cycle de vie des approbations, envoi idempotent, titres
5. `feat(frontend)` : destinataire éditable, statuts réels, Approval Center, UX
6. `fix(infra)` : CORS et Host nginx, TTL
7. `docs` : ce rapport
