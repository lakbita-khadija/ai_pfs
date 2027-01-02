# Installation guide

Three levels, each building on the previous one. Start with level 1: it needs no model and no account.

| Level | Compose files | What you get |
| --- | --- | --- |
| 1. Lab | `docker-compose.yml` | Whole platform with a deterministic stand-in for the model. The AI service has no outbound access |
| 2. Local model | adds `docker-compose.ollama.yml` | Real answers from Qwen2.5:7b |
| 3. Connected | adds `docker-compose.real-tools.yml` and `docker-compose.connected.yml` | Gmail, Drive and Calendar with a test account |

## 1. Requirements

| | Level 1 | Levels 2 and 3 |
| --- | --- | --- |
| Memory | 8 GB | 16 GB |
| Free disk | 30 GB during the build | 36 GB, models included |
| Processor | 4 cores | 4 cores, a GPU is strongly recommended |
| Software | Docker with Compose v2, Git | Same, and [Ollama](https://ollama.com/download) |

These are estimates drawn from a run on a 4-core, 16 GB Linux machine without a GPU. There, the AI service used about 2.2 GB of memory
and Qwen about 6.8 GB. On Windows, use Docker Desktop with WSL 2 and give it enough memory.

The first build needs access to Docker Hub, PyPI, `download.pytorch.org`, `huggingface.co`, GitHub, Maven Central and npm.

## 2. Get the code

```bash
git clone https://github.com/fatima-ezzahra-kasraoui/ai_pfs.git
cd ai_pfs
```

## 3. Configure

```powershell
Copy-Item .env.example .env     # Windows PowerShell
```

```bash
cp .env.example .env            # Linux, macOS
```

Replace the three `change-me` values. To generate a random value:

```powershell
-join ((1..48) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
```

```bash
openssl rand -hex 24
```

`.env` is ignored by Git. Choose `POSTGRES_PASSWORD` before the first start: changing it later does not change the password stored in the
database volume.

## 4. Start

**Level 1**

```bash
docker compose up -d --build
```

**Level 2.** Start Ollama, download the two models, then start the stack.

```bash
ollama pull qwen2.5:7b
ollama pull qwen3-embedding:0.6b
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d --build
```

On Linux, Ollama listens only on the loopback address by default, which containers cannot reach. Set `OLLAMA_HOST=0.0.0.0` in its service
and block port 11434 from the outside with your firewall.

**Level 3.** Follow the [Google OAuth guide](google-oauth.md) first, then:

```bash
docker compose -f docker-compose.yml -f docker-compose.ollama.yml -f docker-compose.real-tools.yml -f docker-compose.connected.yml up -d --build
```

On Windows, `scripts/start-agentshield.ps1 -Mode lab`, `-Mode ollama` or `-Mode connected` runs the same commands after checking the
configuration.

## 5. Check

```bash
docker compose ps
curl http://localhost:8080/api/system/health
./scripts/smoke.sh
```

| Address | Content |
| --- | --- |
| <http://localhost:3000> | Application |
| <http://localhost:8080/api/system/health> | Backend health |
| <http://localhost:8025> | Mailpit, level 3 or local mail mode |

[Acceptance checks](acceptance-checks.md) go further: roles, separation of duties, export.

## 6. Accounts

`analyst`, `approver` and `admin` are created at start-up with the password `DEV_SEED_PASSWORD`, only with `SPRING_PROFILES_ACTIVE=dev`. To
see an approval from both sides, sign in with two accounts in two different browsers or private windows.

For any use beyond a demonstration, set `SPRING_PROFILES_ACTIVE=prod` and serve the application over HTTPS. No account is then created
automatically.

## 7. Stop and restart

```bash
docker compose stop        # stop
docker compose up -d       # start again, with the same -f options as before
docker compose down        # remove containers, keep data
```

`docker compose down -v` also deletes the database and the encrypted Google token.

## Developing without Docker images

| Part | Commands |
| --- | --- |
| Frontend | `cd frontend`, `npm ci`, `npm run dev` |
| AI service | `cd ai-service`, `pip install -r requirements.txt`, `pytest` |
| Backend | `cd backend`, `mvn verify` (Docker needed for Testcontainers) |

Problems: see [troubleshooting](troubleshooting.md).
