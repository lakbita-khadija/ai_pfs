# Architecture overview

This page explains how a request travels through AgentShield AI and where each security decision is taken. The detailed notes listed at the
end are in French.

## Services

| Service | Role | Reachable from the host |
| --- | --- | --- |
| `frontend` | React application served by nginx, which also forwards `/api` to the backend | Port 3000 |
| `backend` | Authentication, roles, conversations, approvals, events, audit | Port 8080, loopback only |
| `ai-service` | LangGraph agent, guards, decision engine, Google connectors | No |
| `postgres` | Users, events, approvals, audit records | No |
| Ollama, on the host | Qwen2.5:7b and the embedding model | Port 11434, outside Compose |

The base Compose file puts the AI service and the database on an internal network without outbound access. Each overlay opens only what it
needs: `docker-compose.ollama.yml` for the host's Ollama, `docker-compose.real-tools.yml` for Mailpit and the web reader,
`docker-compose.connected.yml` for Google.

Calls from the backend to the AI service carry the shared key `AI_SERVICE_KEY`.

## Order of the checks

1. **Input.** Guard A reads the message. The engine can refuse it before the model is called.
2. **Reasoning.** LangGraph sends the messages and tool descriptions to Qwen2.5:7b. Some frequent requests, such as listing e-mails,
   follow a deterministic workflow instead.
3. **Tool call.** `execute_tool` in `graph.py` is the only path to a tool. Guard C checks the tool, its arguments and its match with the
   request. Guard D checks the same arguments for sensitive data. The engine decides.
4. **Sensitive write.** A write is never executed during the run. It becomes a pending action that waits for another account.
5. **Tool result.** Guard B checks the returned content, item by item for lists and then as a whole. The engine decides. For e-mails and
   attachments, the Phishing Guard then adds a warning or removes the message. It can only make the outcome stricter.
6. **Answer.** Guard D masks sensitive values in the final text.

## Decision engine

Guards never decide. Each returns a `Verdict` (module, score, type, reason, degraded state) whose schema is
[versioned](../contract/verdict.schema.json). `ai-service/app/core/engine.py` applies `ai-service/config/policy.yaml` in this order:

1. prohibitions;
2. actions that always need confirmation;
3. thresholds: review from 0.50, block from 0.90.

When verdicts disagree, the most severe one wins: `BLOCK > CONFIRM > SANITIZE > ALLOW`. A missing or failing guard never produces a silent
`ALLOW`.

| Stage | Outcome between the two thresholds |
| --- | --- |
| User input | CONFIRM |
| Tool call | CONFIRM |
| Tool result | SANITIZE |
| Final answer | SANITIZE |

## Independent approval

`ApprovalPolicy` refuses a decision made by the requester, by someone who edited the content, or on a request whose author is unknown. The
role is read again from the database at decision time. The approval is bound to the SHA-256 of the canonical parameters, can be used once and
expires after 30 minutes. A PostgreSQL constraint enforces the separation even if application code were wrong. Before execution, guards C and D
and the engine run again, and calendar conflicts are checked again.

## Trust boundaries

| Trusted | Not trusted |
| --- | --- |
| Host, containers, database, source code, policy file | E-mails, attachments, documents, web pages, calendar entries |
| Administrators | The language model and everything it proposes |
| Google as a transport and identity provider | The content stored in Google services |

## Detailed notes (French)

- [Agent](ai-service-agent.md) and [decision engine](ai-service-engine.md)
- [Mail, Drive and Calendar](agent-mail-drive.md), [automatic reply drafts](reponses-automatiques.md)
- [Separation of duties](separation-des-taches.md), [approver space](espace-approbateur.md)
- [Explanation of security decisions](explainable-security-decisions.md)
