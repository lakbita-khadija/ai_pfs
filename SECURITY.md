# Security policy

AgentShield AI is an academic project. It is not certified for production use, and no response time is guaranteed.

## Reporting a vulnerability

Please do not open a public issue for an exploitable flaw. Use **Security**, then **Report a vulnerability** on the
[GitHub repository](https://github.com/fatima-ezzahra-kasraoui/ai_pfs/security). If private reporting is not available, open an issue that only
asks for a private contact, without technical detail.

A useful report contains the commit, the configuration, the steps to reproduce and the effect. Use fictional data only. Never include a real
e-mail, token or password.

## Supported version

Only the latest state of `main` receives corrections.

## What counts as a vulnerability

- A sensitive action executed without the approval of another account
- A way around authentication, roles or CSRF protection
- A secret or personal value returned although Guard D detected it
- Content withheld by a guard that still reaches the model
- Access to the AI service or the database from the host

An attack sentence that a classifier misses is a known limit of detection. It is still useful: open an ordinary issue with a fictional
example. Known limits are listed in the [threat model](docs/security/README.md).

## If you deploy it

- Use a dedicated Google test account and a short `AGENT_SEND_ALLOWLIST`.
- Set `SPRING_PROFILES_ACTIVE=prod` behind HTTPS. Do not define `DEV_SEED_PASSWORD`.
- Generate random secrets, keep `.env` out of Git and rotate the values after any doubt.
- Keep `AI_SERVICE_KEY`, the AI service and the database off public networks.
