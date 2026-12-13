<div align="center">

# AgentShield AI

### Security, governance and observability for intelligent agents

**Protect the input. Secure the execution. Control the output.**

![React](https://img.shields.io/badge/React-TypeScript-61DAFB?logo=react&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring_Boot-Java-6DB33F?logo=springboot&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Python-009688?logo=fastapi&logoColor=white)
![LangGraph](https://img.shields.io/badge/Agent-LangGraph-694A8E)
![Ollama](https://img.shields.io/badge/LLM-Ollama-222222?logo=ollama)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Database-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active_development-694A8E)

An engineering project developed at **ENSA Marrakech — Cyberdefense**.

[Overview](#overview) · [Architecture](#architecture) · [Security](#security-framework) · [Getting started](#getting-started) · [Evaluation](#evaluation) · [Roadmap](#roadmap)

</div>

---

## Overview

AgentShield AI is a security middleware and observability platform designed to protect LLM-powered agents against adversarial inputs, untrusted external content, unauthorized tool usage and sensitive data exposure.

Unlike a conventional chatbot filter, AgentShield AI applies security controls throughout the agent execution lifecycle. It combines rule-based detection, machine learning, semantic checks and configurable security policies to inspect requests, external context, tool actions and generated responses.

The project provides an integrated environment for interacting with protected agents, monitoring security events, investigating decisions and comparing protected and unprotected execution modes in a controlled laboratory.

## Core capabilities

| Capability | Description |
| --- | --- |
| AI Agent Workspace | Conversational interface with tool execution cards and a security inspector. |
| Secure Access Portal | Authentication interface backed by the existing access-control system. |
| Live Security Monitor | Periodic retrieval of security audit events, filtering and event inspection. |
| Attack Simulation Lab | Controlled comparison of protected and unprotected agent configurations. |
| Multi-layer protection | Four specialized Guards covering input, external context, tool calls and output. |
| Policy-driven decisions | Centralized ALLOW, SANITIZE, CONFIRM and BLOCK decisions. |
| Connected tools | Controlled laboratory access to email, files and web content. |
| Audit and analytics | Security event records, correlation identifiers and detection analytics. |
| Conversation isolation | Initial history isolation and role-aware handling of conversational context. |

## Architecture

```mermaid
flowchart LR
    U[User / Security Analyst] --> UI[React + TypeScript]
    UI --> API[Spring Boot API]
    API --> DB[(PostgreSQL)]
    API --> AI[FastAPI / LangGraph]
    AI <--> LLM[Ollama LLM]
    AI <--> G[Guards A / B / C / D]
    G <--> E[Policy Decision Engine]
    AI <--> T[Controlled Tools]
    T --> M[Email]
    T --> F[Files]
    T --> W[Web]
    classDef primary fill:#694A8E,color:#fff,stroke:#4D356A;
    class UI,AI,G,E primary;
```

The diagram represents logical components, not the exact order of every execution. Security checks and policy decisions can occur multiple times during an agent run.

| Layer | Technology | Responsibility |
| --- | --- | --- |
| Frontend | React, TypeScript, Vite | Workspace, monitoring and investigation interfaces |
| Application API | Java, Spring Boot | Authentication, RBAC, orchestration, audit and persistence |
| AI service | Python, FastAPI, LangGraph | Agent workflow, security checks and tool orchestration |
| Local inference | Ollama, Qwen2.5 | Language model inference in the current laboratory configuration |
| Detection | Rules, TF-IDF, logistic regression, semantic checks | Threat detection and action validation |
| Persistence | PostgreSQL | Application records and execution history |
| Infrastructure | Docker Compose | Reproducible multi-service laboratory environment |

## Security framework

| Guard | Protection layer | Responsibility |
| --- | --- | --- |
| **A** | Input protection | Detect direct prompt injection and instruction override attempts. |
| **B** | External context protection | Inspect untrusted content retrieved from tools and external sources. |
| **C** | Tool and action security | Validate tool calls, parameters and action coherence against policies. |
| **D** | Output protection | Detect and mask sensitive information before exposure. |

### Policy Decision Engine

| Decision | Meaning |
| --- | --- |
| `ALLOW` | Permit the operation according to the applicable policy. |
| `SANITIZE` | Clean or mask content before continuing. |
| `CONFIRM` | Require explicit authorization before proceeding. |
| `BLOCK` | Prevent an operation that violates the security policy. |

Sensitive real-world actions remain restricted in the current laboratory. A complete secure approval-and-resume workflow is still under development.

### Threat model

AgentShield AI addresses direct and indirect prompt injection, tool abuse and sensitive data leakage. Its controls are designed around defense in depth, least privilege, untrusted-content handling and auditable decisions. These controls reduce risk but do not guarantee protection against every adversarial input.

## Platform interfaces

| Interface | Route | Purpose | Roles |
| --- | --- | --- | --- |
| Secure Access Portal | `/login` | Secure entry point | all |
| Overview | `/` | Real KPIs aggregated server-side (24 h / 7 d / 30 d / custom) | all |
| AI Agent Workspace | `/workspace` | Protected agent interaction (Gmail, Drive, Calendar) | all |
| Live Security Monitor | `/monitor` | Guard verdicts with controlled periodic refresh (not streaming) | all |
| Threats & Incidents | `/threats` | Detections and persistent incident workflow | all (manage: analyst, admin) |
| Approval Center | `/approvals` | Human approval of sensitive actions | approver, admin |
| Audit Log | `/audit` | Append-only audit trail; CSV export for admins | analyst, admin |
| Detection Analytics | `/analytics` | Operational statistics vs. dataset evaluation results | all |
| Settings | `/settings` | Profile, real integration status, AI configuration, policies (read-only) | all |

The former Attack Simulation Lab page has been removed from the interface. Datasets, evaluation scripts and the backend simulation API remain available for validating the Guards (see `ai-service/evaluation`).

<!-- Add sanitized screenshots after placing them in docs/images/.
![AI Agent Workspace](docs/images/workspace.png)
![Live Security Monitor](docs/images/monitor.png)
![Secure Access Portal](docs/images/login.png)
-->

## Repository structure

```text
ai_pfs/
├── frontend/       # React and TypeScript application
├── backend/        # Spring Boot application API
├── ai-service/     # Agent orchestration, Guards and evaluation
├── infra/          # Laboratory infrastructure
├── docs/           # Documentation and API contracts
└── docker-compose.yml
```

## Getting started

### Prerequisites

- Git
- Docker Desktop with Docker Compose v2
- Ollama running locally for real inference
- Sufficient memory and storage for the selected models

### Clone the development branch

```powershell
git clone -b feature/khadija-professional-tools https://github.com/lakbita-khadija/ai_pfs.git
cd ai_pfs
```

### Prepare local inference

```powershell
ollama pull qwen2.5:7b
ollama pull qwen3-embedding:0.6b
ollama list
```

Configure the local environment according to the repository's Compose files and environment documentation. Keep credentials outside version control. The trained Guard A artifact may require separate provisioning or training if it is excluded from Git.

### Start the development environment

The following command reflects the current Windows laboratory setup. Verify that the listed overlays exist and that their required environment variables and mounted files are configured before starting.

```powershell
$compose = @(
    '-f', 'docker-compose.yml',
    '-f', 'docker-compose.ollama.yml',
    '-f', 'docker-compose.real-tools.yml',
    '-f', 'docker-compose.local-dev.yml',
    '--profile', 'dev'
)

docker compose @compose config --quiet
docker compose @compose up -d --build
docker compose @compose ps
```

Open the frontend at **http://localhost:5173** and sign in with an authorized development account configured for the laboratory.

```powershell
# Inspect service logs
docker compose @compose logs -f frontend backend ai-service

# Stop the environment without deleting persistent volumes
docker compose @compose stop
```

The connected Gmail overlay is optional and requires separate credential provisioning. Do not enable it without configuring the appropriate authorization and access restrictions.

## Evaluation

The project includes detection experiments, regression tests and controlled agent attack scenarios. The following results describe a local Guard A candidate evaluated on December 1, 2026, at a detection threshold of **0.6254**.

| Held-out dataset | Samples | Precision | Recall | F1 | False positive rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Deepset | 129 | 100.00% | 66.00% | 79.52% | 0.00% |
| JackHhao | 231 | 96.81% | 88.35% | 92.39% | 2.34% |
| **Combined (micro)** | **360** | **97.64%** | **81.05%** | **88.57%** | **1.45%** |

Combined confusion matrix: TP = 124, FP = 3, TN = 204, FN = 29.

These are preliminary held-out, same-source dataset results after overlap filtering, not independent production validation. The candidate did not meet every recall and F1 target. The experimental threshold differs from the current shared runtime review threshold of 0.50. These metrics must not be interpreted as measured performance of the deployed end-to-end system. Availability of the exact trained artifact in Git has not been confirmed.

## Development and testing

Frontend checks, from `frontend/`:

```powershell
npm ci
npx eslint .
npx tsc --noEmit
npx vitest run
npm run build
```

Backend and AI-service tests should be run in their configured development environments. The repository contains unit, integration and security regression tests. A complete test run against the latest integrated commit is still required before declaring release readiness.

Suggested end-to-end checks include legitimate file and email retrieval, benign security questions, direct injection blocking, indirect injection handling, output masking and conversation isolation.

## Roadmap

- [x] Multi-layer Guard architecture and policy engine
- [x] Professional AI Agent Workspace
- [x] Secure Access Portal and Live Security Monitor
- [x] Initial conversation history isolation
- [x] Controlled laboratory tool integration
- [ ] Enhanced Threats & Incidents interface
- [ ] Enhanced Execution Explorer and execution correlation
- [ ] Improved secure conversational memory and intent routing
- [ ] Full Gmail OAuth integration and account isolation
- [ ] Secure confirmation and resumption of sensitive actions
- [ ] Full integrated regression testing and demonstration validation

## Security and responsible use

AgentShield AI is an academic research and engineering project under active development, intended for authorized security testing and controlled laboratory use. It is not yet a production-certified security gateway.

Never commit API keys, OAuth tokens, private keys, `.env` secrets, local credentials or sensitive execution logs. Use synthetic or authorized test data and keep sensitive tool actions restricted until the authorization workflow is validated.

## Project team

Developed as a collaborative engineering project in Cyberdefense at **École Nationale des Sciences Appliquées de Marrakech (ENSA Marrakech)**, Morocco.

- [Project repository](https://github.com/fatima-ezzahra-kasraoui/ai_pfs)
- [Development fork](https://github.com/lakbita-khadija/ai_pfs)
- [Professional tools development branch](https://github.com/lakbita-khadija/ai_pfs/tree/feature/khadija-professional-tools)

## References

- [OWASP GenAI Security Project](https://genai.owasp.org/)
- [LangGraph](https://github.com/langchain-ai/langgraph)
- [Ollama](https://ollama.com/)
- [Deepset prompt injection dataset](https://huggingface.co/datasets/deepset/prompt-injections)
- [JackHhao jailbreak classification dataset](https://huggingface.co/datasets/jackhhao/jailbreak-classification)

---

<div align="center">

**AgentShield AI** · Secure by design. Observable by architecture.

ENSA Marrakech · Cyberdefense · 2026–2027

</div>
