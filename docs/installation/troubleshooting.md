# Troubleshooting

Start with `docker compose ps` and `docker compose logs --tail 100 SERVICE`.

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| Compose says a variable is required | `.env` is missing or a value is empty | Copy `.env.example` and fill in the three required values |
| Port 3000 or 8080 already in use | Another program | Stop it or change the mapping in `docker-compose.yml` |
| The build fails while downloading | Proxy, firewall or unavailable host | Check access to the hosts listed in the [guide](README.md#1-requirements), then run the same command again |
| Backend cannot connect to the database | `POSTGRES_PASSWORD` changed after the first start | Restore the old value, or delete the volume if the data is disposable |
| `403` at sign-in | The browser origin is not allowed | Open `http://localhost:3000` exactly, or adapt `CORS_ALLOWED_ORIGINS` |
| Demo accounts do not exist | Empty `DEV_SEED_PASSWORD` or `prod` profile | Use the `dev` profile for a demonstration |
| Answers look generic and the model is shown as not exposed | Level 1 stand-in | Start with `docker-compose.ollama.yml` |
| Language model unavailable | Ollama stopped, model absent, or loopback-only on Linux | `ollama list`, then see [level 2](README.md#4-start) |
| Very slow answers or timeouts | No GPU | Raise `LLM_TIMEOUT_S_LOCAL` |
| Compose reports a missing path for `google` | The mounted folder does not exist | Create `local-credentials/google` |
| `invalid_grant` | Expired Google test token | Connect the account again |
| `redirect_uri_mismatch` | Redirect URI differs from the one registered | Register the exact URI given in the [OAuth guide](google-oauth.md) |
| An approved action fails after a restart | Pending actions live in the memory of the AI service | Ask the agent again |
| `mvn verify` cannot find Docker | Testcontainers needs it | Start Docker |
