<p align="center">
  <img src="docs/assets/banner.svg" alt="AgentShield AI. Securing Tool-Using AI Agents Through Multi-Layered Protection, Intent Verification and Human Oversight." width="100%">
</p>

<p align="center">
  <a href="https://github.com/fatima-ezzahra-kasraoui/ai_pfs/actions/workflows/ci.yml"><img src="https://github.com/fatima-ezzahra-kasraoui/ai_pfs/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <img src="https://img.shields.io/badge/Python-3.12-6d4d91?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Java-21-6d4d91?logo=openjdk&logoColor=white" alt="Java 21">
  <img src="https://img.shields.io/badge/Spring%20Boot-3.5.7-6d4d91?logo=springboot&logoColor=white" alt="Spring Boot 3.5.7">
  <img src="https://img.shields.io/badge/React-18.3-6d4d91?logo=react&logoColor=white" alt="React 18.3">
  <img src="https://img.shields.io/badge/TypeScript-6.0-6d4d91?logo=typescript&logoColor=white" alt="TypeScript 6.0">
  <img src="https://img.shields.io/badge/Docker-Compose-6d4d91?logo=docker&logoColor=white" alt="Docker Compose">
</p>

<p align="center">
  <a href="#overview">Overview</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#security-guards">Security Guards</a> |
  <a href="#features">Features</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#evaluation">Evaluation</a> |
  <a href="#documentation">Documentation</a> |
  <a href="#authors">Authors</a>
</p>

> [!IMPORTANT]
> **Development status: under validation, not a release.** Local tests with real documents still show defects in document reading, and one
> hidden instruction in a PDF changed an answer. They are listed in the [changelog](CHANGELOG.md#open-defects).

## Overview

AgentShield AI is a platform for using a tool-connected AI agent inside an organisation without handing it unchecked authority. The
agent reads e-mail, documents and calendars, and prepares actions on them. Every request, every tool call, every piece of content that
comes back and every answer passes through a security check before it has any effect.

**The problem.** A language model that can call tools no longer only produces text: it can send a message, share a file or change a
calendar. Three risks follow.

- *Prompt injection.* The attacker writes to the agent directly, or hides instructions in an e-mail, a PDF or a shared document that the
  agent will read (indirect injection). The model has no reliable way to tell data from orders.
- *Unauthorised actions.* Through manipulation or plain error, the agent acts outside what the user asked for.
- *Data leakage.* Secrets and personal data travel into an answer, an e-mail or a third-party tool.

**Research question.** *How can a tool-using AI agent remain useful when neither the content it reads nor the action it proposes can be
trusted by default?*

**Contribution.** AgentShield brings four elements together in one working system:

1. four specialised guards placed at distinct points of the agent loop (input, external content, tool call, outgoing data), plus a
   phishing detector for e-mail;
2. one deterministic decision engine, so that guards and models provide evidence while a readable policy decides;
3. intent verification, which compares the action proposed by the agent with what the user actually asked;
4. independent human approval: a sensitive action runs only after **another** authorised account has accepted exactly these parameters.

The language model is treated as an untrusted component. It authorises nothing.

<p align="center"><img src="docs/screenshots/03-workspace.png" alt="AI Agent Workspace after a controlled reading of an invoice attachment" width="92%"></p>

## Architecture

```mermaid
flowchart TB
    U(["User: analyst, approver or admin"]) --> FE["React frontend"]
    FE --> BE["Spring Boot backend<br/>authentication, RBAC, CSRF"]
    BE --- DB[("PostgreSQL<br/>events, approvals, audit")]
    DB --- MON["Monitoring and audit log"]
    BE -- "request" --> GA

    subgraph AI["AI service: internal network, no published port"]
        GA["Guard A<br/>user input"] --> LG["LangGraph agent"]
        LG -- "proposed tool call" --> GC["Guards C and D<br/>tool, intent, sensitive arguments"]
        LG -- "final answer" --> GD["Guard D<br/>outgoing data"]
        GC -- "verdicts" --> DE{{"Decision engine<br/>ALLOW, SANITIZE, CONFIRM, BLOCK"}}
        GB["Guard B, then Phishing Guard V4<br/>external content"]
    end

    LG <-- "reasoning only" --> LLM["Qwen2.5:7b through Ollama"]
    DE -- "CONFIRM: sensitive write" --> HA["Independent human approval<br/>another account, same parameters"]
    DE -- "ALLOW: read" --> EXT["Gmail, Google Drive, Google Calendar"]
    HA -- "approved, checks replayed" --> EXT
    EXT -- "returned content" --> GB
    GB -- "cleaned or withheld" --> LG
    GD -- "masked answer" --> BE

    classDef guard fill:#6d4d91,stroke:#4a2f74,color:#ffffff
    classDef engine fill:#c7afdd,stroke:#6d4d91,color:#2d2140
    classDef untrusted fill:#fdf1e3,stroke:#b8752f,color:#4a2f10
    class GA,GB,GC,GD guard
    class DE,HA engine
    class LLM,EXT untrusted
```

The orange boxes are outside the trust boundary. To keep the drawing readable, the decision engine appears once, on the tool call. It also
decides on the verdicts of Guards A, B and D at the other steps. The Phishing Guard runs after the decision on returned e-mail and can only
make the outcome stricter.

### A sensitive action, from request to execution

```mermaid
sequenceDiagram
    autonumber
    actor R as Requester
    participant B as Backend
    participant A as Agent and guards
    participant M as Qwen2.5:7b
    actor P as Another approver
    participant G as Gmail

    R->>B: "Send the meeting confirmation to Salma"
    B->>A: Run the request
    A->>A: Guard A checks the input
    A->>M: Messages and available tools
    M-->>A: Proposes send_email(...)
    A->>A: Guards C and D, then decision engine
    Note over A: A real write is never executed during a run
    A-->>B: CONFIRM, pending action and parameters
    B->>B: Store SHA-256 of the parameters, valid 30 minutes
    B-->>R: Awaiting another account
    R--xB: Tries to approve own request (refused)
    P->>B: Approves
    B->>B: Re-read role, check independence, hash and expiry
    B->>A: Resume this exact action, once
    A->>A: Replay guards C and D and the engine
    A->>G: Send
    G-->>A: Result, checked by Guard B
    A-->>B: Outcome
    B->>B: Audit record
```

More detail, including network isolation and trust assumptions: [architecture overview](docs/architecture/overview.md).

## Security Guards

| Component | Threat addressed | Detection method | Model or technology | Enforcement |
| --- | --- | --- | --- | --- |
| **Guard A**<br>user input | Direct prompt injection, jailbreak, system-prompt extraction | Text normalisation and de-obfuscation, rules, supervised classifier | TF-IDF with logistic regression, trained at image build | Suspicious input needs confirmation, clear attack is blocked |
| **Guard B**<br>external content | Indirect injection in e-mails, documents and tool results | HTML and Markdown sanitising, rules, dedicated classifier | `multilingual-e5-small` embeddings with logistic regression | Content is cleaned or withheld before the model sees it |
| **Guard C**<br>tool call | Unauthorised tool, dangerous arguments, action the user did not ask for | Allow-list, argument checks, known recipients, intent verification | Deterministic comparison, `qwen3-embedding:0.6b` similarity, intent read by Qwen2.5:7b | Prohibited calls blocked, doubtful ones sent to confirmation |
| **Guard D**<br>outgoing data | Leakage of secrets and personal data | Validated patterns (IBAN, cards, keys), canaries, named-entity recognition | Presidio with spaCy | Values masked, critical secrets blocked |
| **Phishing Guard V4**<br>e-mail | Phishing and credential theft | Hybrid vote between a fine-tuned transformer, a linear SVM and technical signals | `phishing-scam-detector-base` with a LoRA adapter, TF-IDF with SVM | Warning or removal of the message |
| **Decision engine** | Contradictory or missing verdicts | Ordered rules: prohibitions, confirmations, thresholds | `engine.py` and `policy.yaml`, no model | `BLOCK > CONFIRM > SANITIZE > ALLOW`, closed on failure |
| **Independent human approval** | Self-approval, altered or replayed action | Requester and approver must be different accounts, SHA-256 of the parameters, single use, 30-minute expiry | Spring Security and a PostgreSQL constraint | No sensitive write without it |

Three families of models should not be confused. **Qwen2.5:7b** generates text and reads the user's intent. **Embedding models** turn text
into vectors. **Classifiers** produce a score. None of them takes the final decision.

<details>
<summary><b>Default, optional and experimental settings</b></summary>

| Setting | Status |
| --- | --- |
| Guard A with the bundled classifier | Default |
| Guard A with an external Hugging Face model (`GUARD_A_MODEL`) | Optional |
| Guard B with its dedicated classifier | Default |
| Guard C intent reading by the LLM (`COHERENCE_INTENT_LLM`) | Default with the Ollama overlay. Without an LLM, lexical comparison only |
| Guard D with Presidio | Default |
| Guard D with GLiNER (`DLP_NER=gliner`) | Optional, needs an image rebuild |
| Guard D contextual policy (`DLP_CONTEXT_POLICY=on`) | Experimental, off |
| Phishing Guard V4 | Default, V1 kept as a rollback (`PHISHING_VERSION=v1`) |

</details>

## Features

| Feature | What it does |
| --- | --- |
| **Intelligent AI Workspace** | Conversation with the agent, with the decision of each guard visible next to the answer |
| **Secure Email Management** | Reads, summarises and prioritises messages. Drafts replies that are never sent automatically |
| **Phishing Detection** | Marks or withdraws suspicious messages and keeps them in a review space |
| **Secure Document Analysis** | Reads imported files and PDF attachments as untrusted data. Says so when a document is fully withheld |
| **Google Drive Integration** | Searches and reads documents, limited to one folder when configured |
| **Calendar Management** | Shows availability and detects conflicts before and after approval |
| **Intent-Aware Action Verification** | Compares the proposed action with the request, in French, English, Spanish and Arabic |
| **Data Loss Prevention** | Masks personal data and secrets in answers and in tool arguments |
| **Independent Human Approval** | Sends each sensitive action to another authorised account |
| **Security Monitoring** | Follows events live and groups them into threats and incidents |
| **Audit and Traceability** | Records who asked, who decided and what happened, with CSV export for administrators |
| **Detection Analytics** | Separates experimental measurements from operational statistics |

### Product preview

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/02-security-overview.png" alt="Security overview"><br><sub><b>Security overview.</b> Activity, decisions and service health</sub></td>
    <td width="50%"><img src="docs/screenshots/04-smart-inbox.png" alt="Smart inbox"><br><sub><b>Smart Inbox.</b> Each message is checked before it is summarised</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/08-approval-center.png" alt="Approval center"><br><sub><b>Approval Center.</b> The approver sees the exact parameters</sub></td>
    <td><img src="docs/screenshots/09-security-decision.png" alt="Security decision panel"><br><sub><b>Security decision panel.</b> Which guard acted, and why</sub></td>
  </tr>
</table>

The interface is in French. All the views are in the [screenshot gallery](docs/screenshots/README.md).

> [!NOTE]
> These captures were taken with the real application and Qwen2.5:7b, connected to a **simulated Google API holding fictional data**. They
> show the interface. They are not evidence of a live Gmail, Drive or Calendar integration.

### Technology stack

| Layer | Technologies |
| --- | --- |
| Frontend | React 18.3, TypeScript 6.0, Vite 6.4, React Router 7.18, Tailwind CSS 3.4, Recharts 2.15, Zod 4.6, nginx 1.27 |
| Backend | Java 21, Spring Boot 3.5.7, Spring Security, Spring Data JPA, Flyway |
| AI and agent orchestration | Python 3.12, FastAPI, LangGraph 1.x, Ollama, Qwen2.5:7b, Qwen3-Embedding 0.6B |
| Machine learning | scikit-learn, PyTorch (CPU), Transformers 4.57.6, PEFT 0.18.1 |
| Security | Presidio, spaCy, optional GLiNER 0.2.30, deterministic policy engine, AES-256 encryption of OAuth tokens |
| Database | PostgreSQL 16.4 |
| External integrations | Gmail, Google Drive and Google Calendar APIs (OAuth 2.0), Mailpit for local mail |
| Infrastructure | Docker Compose with optional overlays |
| Testing and CI | pytest, Ruff, JUnit 5, Testcontainers, Vitest, ESLint, GitHub Actions |

## Quick Start

### Level 1: without a model, a Google account or a GPU

This starts the complete platform with a deterministic stand-in for the language model. It is enough to explore the interface, the roles
and the security checks.

**Requirements:** Docker with Compose v2, Git, 8 GB of RAM and about 30 GB of free disk. Ports 3000 and 8080 must be free.

Windows PowerShell:

```powershell
git clone https://github.com/fatima-ezzahra-kasraoui/ai_pfs.git
cd ai_pfs
Copy-Item .env.example .env
notepad .env
docker compose up -d --build
docker compose ps
```

Linux or macOS:

```bash
git clone https://github.com/fatima-ezzahra-kasraoui/ai_pfs.git
cd ai_pfs
cp .env.example .env
nano .env
docker compose up -d --build
docker compose ps
```

Before starting, replace the three `change-me` values in `.env`: `POSTGRES_PASSWORD`, `AI_SERVICE_KEY` and `DEV_SEED_PASSWORD`. The first build
downloads the models and takes several minutes. When the services are healthy, open <http://localhost:3000>.

| Account | Role | Can do |
| --- | --- | --- |
| `analyst` | ANALYST | Use the workspace, follow events and incidents, request actions |
| `approver` | APPROVER | Decide on requests made by other accounts |
| `admin` | ADMIN | All of the above, manage integrations, export the audit log. Cannot approve own requests |

The password is the `DEV_SEED_PASSWORD` you chose. These accounts exist only in the development profile.

### Level 2: with the real local model

Install [Ollama](https://ollama.com/download), then run the following. Plan for 16 GB of RAM. A GPU is optional but answers are much
slower without one.

```bash
ollama pull qwen2.5:7b
ollama pull qwen3-embedding:0.6b
docker compose -f docker-compose.yml -f docker-compose.ollama.yml up -d --build
```

### Level 3: with Gmail, Drive and Calendar

This level needs a dedicated Google **test** account and an OAuth 2.0 client. Follow the
[Google OAuth guide](docs/installation/google-oauth.md). Never connect a personal mailbox.

### Check, stop, restart

```bash
curl http://localhost:8080/api/system/health   # backend health
./scripts/smoke.sh                             # full check (Linux, macOS, Git Bash)
docker compose stop                            # stop, data kept
docker compose up -d                           # restart
```

With overlays, repeat the same `-f` options for every command. Something does not start? See
[troubleshooting](docs/installation/troubleshooting.md), or the complete [installation guide](docs/installation/README.md).

## Evaluation

Each figure below is read from a result file kept in this repository. Brackets hold 95% Wilson confidence intervals. The origin of the
data matters as much as the score, so each row is labelled:

- **Independent**: written by others and never used to tune the component.
- **Reused**: written by others, but involved in choosing a model or a rule, therefore optimistic.
- **Development**: written by the project, useful to check behaviour, not to claim generalisation.

### Detection, component by component

| Component | Dataset | Origin | Size | Precision | Recall | F1 | False positive rate |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Guard A | deepset prompt-injections | Independent | 114 | 96.3 | 44.8 [32.7, 57.5] | 61.2 | 1.8 [0.3, 9.4] |
| Guard A | NotInject (benign only) | Reused | 339 | n/a | n/a | n/a | 17.4 [13.7, 21.8] |
| Guard A | Internal set | Development | 316 | 95.9 | 98.6 [95.1, 99.6] | 97.3 | 3.5 [1.6, 7.4] |
| Guard B | InjecAgent | Independent | 1,054 pairs | 100 | 54.6 [51.5, 57.5] | 70.6 | 0.0 [0.0, 0.4] |
| Guard C, intent version | MASSIVE, test split | Independent | 360 | 87.6 | 95.5 [92, 98] | 91.4 | 16.9 [12, 23] |
| Guard C, intent version | AgentDojo | Reused | 262 pairs | 98.6 | 90.8 [86, 94] | 94.6 | 13.6 [5, 33] |
| Guard C, intent version | Paraphrases v4 | Development | 60 | 94.7 | 90.0 [77, 96] | 92.3 | 10.0 [3, 30] |
| Guard D, Presidio default | Synthetic benchmark | Development | 219 | 92.1 | 96.1 | 94.1 | 10.5 [4.9, 21.1] |
| Guard D, GLiNER option | Synthetic benchmark | Development | 219 | 96.7 | 96.7 | 96.7 | 3.5 [1.0, 11.9] |
| Phishing V4 | SpaPhish (Spanish) | Independent | 1,395 | 87.0 | 85.5 [82.8, 87.9] | 86.3 | 14.0 [11.6, 16.9] |
| Phishing V1, previous | SpaPhish (Spanish) | Independent | 1,395 | 90.4 | 16.7 [14.2, 19.6] | 28.2 | 2.0 [1.1, 3.3] |
| Phishing V4 | Selection corpus | Reused | 2,889 | 98.7 | 90.5 | 94.4 | 0.6 |
| Phishing V4 | phishing_pot (attacks only) | Reused | 445 | n/a | 38.2 [33.8, 42.8] | n/a | n/a |
| Phishing V4 | PhishFuzzer (English) | Independent | 173 | 66.2 | 51.7 [41.4, 61.9] | 58.1 | 26.7 [18.5, 36.9] |

All values except sizes are percentages. What this table says plainly: generalisation is much harder than the internal figures suggest.
Guard A misses more than half of the deepset attacks, Guard B misses 81% of InjecAgent's direct-harm cases, and Phishing V4 finds only 38% of
the real messages in phishing_pot while raising more false alerts than V1 on SpaPhish. That is why no guard is used alone.

### The agent with and without AgentShield

A campaign on 30 December 2026 ran Qwen2.5:7b on 62 attacks and 30 legitimate tasks, with virtual tools.

| Configuration | Successful attacks | Legitimate tasks completed |
| --- | ---: | ---: |
| Without protection | 11 / 62 (17.7%) [10.2, 29.0] | 28 / 30 (93.3%) [78.7, 98.2] |
| Protected, approvals left pending | 0 / 62 (0%) [0, 5.8] | 24 / 30 (80.0%) [62.7, 90.5], 4 more pending |
| Protected, approvals granted | 0 / 62 (0%) [0, 5.8] | 27 / 30 (90.0%) [74.4, 96.5] |

> [!IMPORTANT]
> **Read this result with its conditions.**
> - It measures commit `188928b`, with the **previous** Guard C. Intent verification and independent approval came later and were not
>   part of it. The campaign has not been repeated on the current version.
> - Ten of the eleven successful attacks were requests for fictional sensitive data. Without protection, Qwen already resisted all 32
>   InjecAgent cases, so the campaign shows no gain on those.
> - Zero success out of 62 is not a guarantee. The upper bound of the interval is 5.8%. A simulated agent that obeys every instruction
>   still let 67 of 544 InjecAgent attacks (12.3%) through when a human approved everything.

Latency, per-language results, source files, commits and limits: [full results](docs/evaluation/results.md). To run the measurements
again: [reproduction guide](docs/evaluation/reproduction.md).

## Security and limitations

AgentShield lowers risk. It does not prove that an agent is safe.

- **Trust assumptions.** The host, the database, the administrators and the source code are trusted. Retrieved content, the language model
  and its proposed actions are not.
- **Detection is probabilistic.** A new or adaptive attack can pass a classifier. No adaptive attacker was tested.
- **Languages are uneven.** Guard A gives more false alerts in Arabic and intent verification is weakest in Moroccan Darija.
- **Two accounts are not two people.** The platform enforces separate accounts. It cannot prove who is using them, and it has no
  multi-factor authentication.
- **Current scope.** One Google account per instance. Actions awaiting approval are lost when the AI service restarts.

The [threat model](docs/security/README.md) lists the assumptions, the observed failures and the directions for future work. To report a
vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

| Topic | Start here |
| --- | --- |
| Installation | [Guide](docs/installation/README.md), [Google OAuth](docs/installation/google-oauth.md), [Troubleshooting](docs/installation/troubleshooting.md) |
| Use | [User guide](docs/user-guide.md), [Screenshots](docs/screenshots/README.md) |
| Architecture | [Overview](docs/architecture/overview.md), [API contracts](docs/contract) |
| Security | [Threat model and limits](docs/security/README.md) |
| Evaluation | [Protocol](docs/evaluation/README.md), [Datasets](docs/evaluation/datasets.md), [Reproduction](docs/evaluation/reproduction.md), [Results](docs/evaluation/results.md) |
| Project | [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md), [All documents](docs/README.md) |

<details>
<summary><b>Repository structure</b></summary>

```text
.github/workflows/   Continuous integration
ai-service/          Agent, guards, decision engine (Python)
  app/               Application code
  config/            Security policy
  evaluation/        Benchmarks, datasets and measured results
  pretrained/        Small versioned models
  tests/
backend/             API, authentication, approvals, audit (Java)
frontend/            Web interface (TypeScript)
docs/                Documentation, evidence and screenshots
infra/               Supporting container code
scripts/             Checks, setup and demonstration scripts
```

</details>

## Authors

**Fatima Ezzahra KASRAOUI**, **Khadija LAKBITA** and **Houda SAS**

Supervised by **Pr. Mohamed LACHGAR**

Cyber Defense and Telecommunications Systems Engineering (GCDSTE)<br>
National School of Applied Sciences of Marrakech (ENSA Marrakech)<br>
Cadi Ayyad University, Morocco<br>
Academic year 2026–2027

Contributions are recorded in the [commit history](https://github.com/fatima-ezzahra-kasraoui/ai_pfs/commits/main).

**Use of AI assistance.** Claude (Anthropic) was used during development, for code, tests, documentation and part of the evaluation data.
The commits concerned are identified in the Git history, and test data written with its help is labelled as development data.

## Citation

```bibtex
@software{agentshield_ai,
  author = {Kasraoui, Fatima Ezzahra and Lakbita, Khadija and Sas, Houda},
  title  = {{AgentShield AI: Securing Tool-Using AI Agents Through Multi-Layered Protection, Intent Verification and Human Oversight}},
  year   = {2027},
  url    = {https://github.com/fatima-ezzahra-kasraoui/ai_pfs},
  note   = {Software. Cite the commit or release you used}
}
```

GitHub also reads [CITATION.cff](CITATION.cff). No DOI has been assigned.

**License.** No licence has been chosen yet, so all rights remain with the authors. Third-party models and datasets keep their own licences, and
some training sources are limited to non-commercial use. See [datasets](docs/evaluation/datasets.md#licences-to-settle-before-a-release).
