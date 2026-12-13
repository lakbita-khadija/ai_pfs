# AgentShield AI — Remettre le projet en fonctionnement (Git Bash, Windows)

Ce guide relance AgentShield AI en local à partir de la branche `feat/premium-dashboard-finalization` (refonte premium, construite sur `feat/finalisation-stabilisation` / PR 13 du fork `lakbita-khadija/ai_pfs`). Toutes les commandes sont pour **Git Bash** sous Windows, avec Docker Desktop.

> **Interdits** : `docker compose down -v`, `docker volume rm`, `docker system prune`, `git reset --hard`, `git clean -fd`. Aucune commande de ce guide ne supprime un volume, la base PostgreSQL, les jetons OAuth, les modèles ou votre `.env`.

---

## 0. Ce qu'il faut avoir

| Élément | Vérification |
|---------|--------------|
| Docker Desktop démarré | `docker version` |
| Git Bash | `git --version` |
| Ollama sur Windows (pour le vrai LLM) | `curl -s http://localhost:11434/api/tags` |
| Dossier du projet | `~/ai_pfs-final` (soit `C:\Users\a\ai_pfs-final`) |

Le projet Compose s'appelle `agentshield`. Le volume de la base est donc `agentshield_pgdata`.

---

## 1. État des lieux (lecture seule)

```bash
cd ~/ai_pfs-final
git status --short
git branch --show-current
docker compose -p agentshield ps
docker volume ls | grep agentshield
```

Si `git status` montre des fichiers modifiés, mettez-les de côté avant de changer de branche (voir l'étape 2).

---

## 2. Sauvegarde (rien n'est supprimé)

```bash
cd ~/ai_pfs-final
BK=~/ai_pfs-sauvegarde-$(date +%Y%m%d-%H%M)
mkdir -p "$BK"

cp .env "$BK/.env"
[ -d local-credentials ] && cp -r local-credentials "$BK/"

# Modifications locales éventuelles, conservées dans un stash nommé
git stash push -u -m "avant-finalisation-$(date +%Y%m%d-%H%M)" || true

# Sauvegarde de la base (si le conteneur postgres tourne)
docker compose -p agentshield exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$BK/agentshield.sql"
ls -la "$BK"
```

Pour récupérer vos modifications plus tard : `git stash list`, puis `git stash apply stash@{0}`.

---

## 3. Récupérer le code

```bash
cd ~/ai_pfs-final
git fetch origin
git switch feat/premium-dashboard-finalization
git pull
git log --oneline -10
```

Le dernier commit doit être un commit `docs:` de la finalisation premium. Cette branche contient tout `feat/finalisation-stabilisation` (PR 13) : rien n'est perdu.

### Ce que la finalisation premium change au démarrage

| Élément | Effet | Action |
|---------|-------|--------|
| Migration Flyway **V5** | Ajoute des colonnes à `events` (`stage`, `latency_ms`, `reason_code`), les tables `audit_log` (ajout seul), `incidents`, `incident_notes` | Automatique au démarrage du backend. **Aucune donnée existante n'est supprimée** ; les anciens événements gardent leurs valeurs |
| Backend (Java) | Nouveaux endpoints `/api/dashboard/summary`, `/api/audit/log`, `/api/incidents`, `/api/approvals/stats`… | Reconstruire l'image `backend` |
| Frontend (React) | Nouvelle interface, page Attack Simulation Lab retirée | Reconstruire l'image `frontend` |
| Service IA (Python) | `/internal/integrations`, rapports d'évaluation, verdict phishing | Aucun nouveau paquet : un **redémarrage** suffit avec `docker-compose.local-dev.yml` |
| Variables d'environnement | Aucune nouvelle variable obligatoire. `VITE_SIMULATION_MOCK` n'est plus utilisée | Rien à changer dans `.env` |

---

## 4. Vérifier le `.env`

Le `.env` n'est jamais écrasé. Comparez-le à `.env.example` :

```bash
grep -E '^(POSTGRES_|AI_SERVICE_KEY|DEV_SEED_PASSWORD|CORS_ALLOWED_ORIGINS|OLLAMA_LLM_MODEL|AGENT_SEND_ALLOWLIST|APPROVAL_TTL_S)' .env | sed -E 's/^((POSTGRES_PASSWORD|AI_SERVICE_KEY|DEV_SEED_PASSWORD)=).*/\1***/'
```

Lignes indispensables (à ajouter avec un éditeur si elles manquent) :

```dotenv
CORS_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
OLLAMA_LLM_MODEL=qwen2.5:7b
DEV_SEED_PASSWORD=<votre mot de passe de dev>
AGENT_SEND_ALLOWLIST=<adresse ou domaine de TEST autorisé>
```

- `CORS_ALLOWED_ORIGINS` sans `http://localhost:3000` provoque un **403 au login**.
- Sans `OLLAMA_LLM_MODEL`, l'overlay Ollama utilise `ministral-3:14b` par défaut.
- Si votre `.env` contient `APPROVAL_TTL_S=1800`, remplacez par `1920` ou supprimez la ligne : l'approbation du backend (30 min) doit expirer avant celle du service IA.

---

## 5. Préparer Ollama (une seule fois)

```bash
ollama list
# Seulement si absents :
ollama pull qwen2.5:7b
ollama pull qwen3-embedding:0.6b
```

Les modèles déjà présents ne sont pas retéléchargés.

---

## 6. Jeton Google (mode connecté uniquement)

Le mode connecté lit `local-credentials/google/token.json`. Vérifiez sa présence, sans afficher son contenu :

```bash
ls -la local-credentials/google/token.json
```

S'il manque ou a été révoqué (compte Google de **test** uniquement) :

```bash
pip install google-auth-oauthlib
python scripts/google_oauth_setup.py --client-secret ~/Downloads/client_secret_XXX.json
```

---

## 7. Démarrer

### 7a. Mode complet (Ollama + outils réels + Gmail/Drive/Agenda)

```bash
cd ~/ai_pfs-final
F="-f docker-compose.yml -f docker-compose.ollama.yml -f docker-compose.real-tools.yml -f docker-compose.connected.yml -f docker-compose.local-dev.yml"

# Ne reconstruit que ce qui a changé côté Java et React
docker compose -p agentshield $F build backend frontend
docker compose -p agentshield $F up -d

# Le code Python est monté par local-dev : un redémarrage suffit
docker compose -p agentshield $F restart ai-service
```

### 7b. Mode simple (vérification rapide, sans Ollama ni Google)

Le LLM est simulé (`LLM_PROVIDER=mock` par défaut) et aucun e-mail réel ne part.

```bash
docker compose -p agentshield -f docker-compose.yml -f docker-compose.local-dev.yml build backend frontend
docker compose -p agentshield -f docker-compose.yml -f docker-compose.local-dev.yml up -d
```

### Quand reconstruire `ai-service`

Uniquement si `ai-service/requirements*.txt` ou `ai-service/Dockerfile` a changé, ou si vous n'utilisez pas `docker-compose.local-dev.yml`. C'est long, car l'image entraîne les classifieurs :

```bash
docker compose -p agentshield $F build ai-service
```

---

## 8. Vérifier que tout tourne

```bash
docker compose -p agentshield $F ps                 # postgres, ai-service, backend : healthy
curl -s http://localhost:8080/api/system/health; echo
docker compose -p agentshield $F logs backend | grep -iE "flyway|migrat" | tail -5   # V5 appliquée
docker compose -p agentshield $F logs --tail=30 ai-service
./scripts/smoke.sh                                  # vérifie la santé et l'isolation réseau
```

Ouvrez ensuite http://localhost:3000 et connectez-vous avec `analyst`, `approver` ou `admin` et le mot de passe `DEV_SEED_PASSWORD`.

---

## 9. Contrôle fonctionnel en 5 minutes

1. En `analyst` : « Rédige un e-mail à l'équipe pour annoncer la réunion de lundi ». Le brouillon s'affiche proprement, sans `type:` ni `destinataire:`, et « Rédige » n'est pas masqué en [PERSONNE].
2. Le champ **À** est vide et **Envoyer** est grisé. Saisissez l'adresse de test et cliquez sur Envoyer : le statut passe à « En attente d'approbation ».
3. En `approver` (autre navigateur ou fenêtre privée) : l'Approval Center montre le demandeur et les arguments exacts. Approuvez.
4. Côté `analyst`, le statut passe par « Exécution en cours » puis « Envoyé » seulement si Gmail confirme. Sinon il affiche « Échec » ou « Bloqué » avec le motif.
5. Renommez la conversation : le titre généré par l'IA ne l'écrase plus.
6. **Vue d'ensemble** : les compteurs (requêtes analysées, bloquées, en attente…) ont augmenté de la bonne valeur ; changez la période (24 h / 7 j / 30 j).
7. **Approval Center** : la demande approuvée apparaît dans l'onglet « Approuvées » avec son exécution réelle et son historique.
8. **Journal d'audit** (en `analyst` ou `admin`) : connexion, message traité, demande créée, approbation et exécution sont tracés.
9. **Paramètres → Intégrations Google** : cliquez « Vérifier maintenant » (en `analyst` ou `admin`). Gmail, Drive et Agenda ne passent à « Connecté » qu'après un vrai appel réussi.

L'étape 3 envoie un vrai e-mail en mode connecté : n'utilisez qu'un destinataire de test.

---

## 10. Dépannage

| Symptôme | Cause probable | Correction |
|----------|----------------|-----------|
| 403 ou « identifiants invalides » au login | Origine absente de CORS (`http://127.0.0.1:3000` n'est pas `http://localhost:3000`) ou ancienne image frontend | Corriger `CORS_ALLOWED_ORIGINS` dans `.env`, puis `docker compose -p agentshield $F up -d --build frontend backend` |
| `ai-service` unhealthy, `ModuleNotFoundError` | Image ancienne sans le code monté | Ajouter `-f docker-compose.local-dev.yml`, ou reconstruire `ai-service` |
| Réponses « LLM indisponible » ou délai dépassé | Ollama arrêté ou modèle absent | `ollama list`, lancer Ollama, vérifier `OLLAMA_LLM_MODEL` ; augmenter `LLM_TIMEOUT_S_LOCAL` si la machine est lente |
| Backend en boucle au démarrage | Postgres pas prêt ou migration en échec | `docker compose -p agentshield $F logs backend | grep -i error` |
| « Échec » après approbation, juste après un redémarrage d'`ai-service` | Les actions suspendues du service IA sont en mémoire | Comportement voulu (rien n'est envoyé) : renvoyer le brouillon |
| Gmail : `invalid_grant` | Jeton expiré ou révoqué | Refaire l'étape 6 |
| Envoi « Bloqué » | Adresse hors `AGENT_SEND_ALLOWLIST`, ou contenu bloqué par une garde | Lire le motif affiché ; ne pas contourner la garde |
| Port 3000 ou 8080 déjà utilisé | Autre application | `netstat -ano | grep -E ':3000|:8080'` puis fermer l'application concernée |
| Vieille interface dans le navigateur | Cache | Ctrl+F5 |
| Une page affiche « Accès non autorisé pour votre rôle » | Page réservée (ex. Approval Center pour `approver`/`admin`, Journal d'audit pour `analyst`/`admin`) | Se connecter avec le bon compte ; ce n'est pas une panne |
| Workspace : « Execution unavailable » | LLM simulé ou service IA indisponible : le backend refuse volontairement de montrer une réponse simulée | Démarrer Ollama et utiliser l'overlay `docker-compose.ollama.yml` |
| Gmail/Drive « Non vérifié » | Jeton présent mais jamais testé | Paramètres → Intégrations Google → « Vérifier maintenant » |
| Detection Analytics : section opérationnelle vide | Aucune activité réelle sur la période (les simulations sont exclues) | Utiliser le Workspace, ou élargir la période |

Pour suivre les journaux en direct : `docker compose -p agentshield $F logs -f backend ai-service`.

---

## 11. Arrêter sans rien perdre

```bash
docker compose -p agentshield $F stop      # arrête, garde conteneurs et volumes
# ou
docker compose -p agentshield $F down      # retire les conteneurs, garde les volumes (sans -v)
```

---

## 12. Lancer les tests (facultatif)

```bash
cd ~/ai_pfs-final/ai-service && python -m pytest -o addopts="" -q
cd ~/ai_pfs-final/frontend && npm ci && npm test && npm run build
cd ~/ai_pfs-final/backend && mvn test      # Maven et Docker requis
```

Résultats mesurés le 13/12/2026 sur la branche `feat/premium-dashboard-finalization` :

| Suite | Résultat | Nature des tests |
|-------|----------|------------------|
| Frontend (vitest) | 195 tests / 19 fichiers, tous réussis ; `tsc -b`, `eslint` et `vite build` propres | Unitaires et composants avec API **mockée** : ils ne prouvent pas l'intégration réelle |
| Backend (`mvn test`) | 192 exécutés, 0 échec, 0 erreur, 2 ignorés (`RealAiServiceE2ETest`, qui exige un service IA réel démarré) | Unitaires + intégration **Testcontainers** (PostgreSQL réel, Flyway V1→V5) ; le service IA y est simulé par un serveur HTTP de test |
| Service IA (pytest) | 1142 réussis, 1 xfail attendu | Unitaires ; les modèles lourds et Google/Ollama ne sont pas appelés |

Aucune de ces suites n'appelle un vrai LLM ni les vraies API Google : l'intégration réelle se vérifie avec la procédure de démo ci-dessus.
