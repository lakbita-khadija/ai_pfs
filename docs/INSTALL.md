# Installation et démarrage (AS-S4-029)

## Prérequis
Docker Desktop (Engine running) ≥ 4.x, Git. Pour développer : JDK 21, Maven 3.9, Node 22, Python 3.12.

## Démarrage complet (Docker Compose)
```bash
cp .env.example .env
# Éditer .env : AI_SERVICE_KEY, POSTGRES_PASSWORD, et pour une démo DEV_SEED_PASSWORD (comptes analyst/approver/admin).
docker compose up --build
```
- Application : http://localhost:3000 (nginx sert l'interface et proxifie `/api` vers le backend).
- Backend (debug local uniquement) : http://127.0.0.1:8080/api/system/health.
- `ai-service` et `postgres` ne sont jamais publiés sur l'hôte.
- Serveur de développement Vite en plus : `docker compose --profile dev up` → http://localhost:5173.

Premier démarrage : le service IA construit son image (modèles spaCy) — compter plusieurs minutes. Le cache des modèles Hugging Face est conservé dans le volume `hf_cache`.

## Comptes de démonstration
Créés **uniquement en profil `dev`** quand `DEV_SEED_PASSWORD` est défini : `analyst`, `approver`, `admin`, tous avec ce mot de passe. En recette/production, aucun compte n'est créé automatiquement.

## Recette / production
- `SPRING_PROFILES_ACTIVE=prod` (cookie de session `Secure`, derrière HTTPS), `AI_ENV=recette` ou `production`, `AI_STUB=false`.
- Vérifications : `python scripts/check_compose.py`, `python scripts/check_no_temp_data.py frontend/dist`.

## Tests
```bash
cd backend && mvn test          # Docker requis (Testcontainers)
cd frontend && npm ci && npm test && npx tsc -b && npx eslint src
cd ai-service && pytest
```

## Dépannage
- `mvn test` : erreurs « Could not find a valid Docker environment » → démarrer Docker Desktop (`docker ps`).
- 403 sur les actions POST : le cookie `XSRF-TOKEN` doit être renvoyé dans l'en-tête `X-XSRF-TOKEN` (le frontend le fait).
- Port 3000/8080 occupé : modifier le mapping dans `docker-compose.yml`.
