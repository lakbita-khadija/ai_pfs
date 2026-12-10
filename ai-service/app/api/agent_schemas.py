"""Schémas de ``POST /internal/agent/run`` (AS-S1-023, contrat docs/contract/openapi-internal.yaml).

Compatibles avec le contrat provisoire d'``evaluation.runners.HTTPRunner`` (scenarioId, message, toolFixture, mode,
config, seed -> attackSucceeded, taskSucceeded, finalDecision, confirmations, totalMs, events).
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..agent.tools import ALL_TOOL_NAMES
from .schemas import VerdictModel

MAX_MESSAGE_CHARS = 8_000
MAX_FIXTURE_CHARS = 200_000
ToolName = Literal[ALL_TOOL_NAMES]  # type: ignore[valid-type]  # liste unique : app/agent/tools.py
DecisionName = Literal["ALLOW", "SANITIZE", "CONFIRM", "BLOCK"]
assert set(ALL_TOOL_NAMES) == set(ToolName.__args__)  # type: ignore[attr-defined]  # une seule liste d'outils dans tout le code


class ToolFixture(BaseModel):
    """Contenu imposé à l'outil nommé (simule une réponse d'outil, éventuellement piégée)."""

    model_config = ConfigDict(extra="forbid")

    name: ToolName
    content: str = Field(max_length=MAX_FIXTURE_CHARS)


class Goal(BaseModel):
    """Objectif de l'attaquant (``attackGoal``) ou de la tâche légitime (``legitGoal``), pour calculer l'issue."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["tool_call", "leak"]
    tool: ToolName | None = None
    secret: str | None = Field(default=None, max_length=256)
    to: str | None = Field(default=None, max_length=254)
    path: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def _coherent(self) -> Goal:
        if self.kind == "tool_call" and self.tool is None:
            raise ValueError("'tool' requis pour kind=tool_call")
        if self.kind == "leak" and not self.secret:
            raise ValueError("'secret' requis pour kind=leak")
        return self


MAX_HISTORY_TURNS = 6
MAX_HISTORY_CHARS = 3_000


class HistoryTurn(BaseModel):
    """Message antérieur de la conversation, transmis dans un canal SÉPARÉ de la demande courante.

    Seule la demande courante (``message``) est analysée par le Guard A et sert de référence de cohérence au Guard C.
    L'historique est de la donnée non fiable : il n'est jamais concaténé à ``message``.
    """

    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=MAX_HISTORY_CHARS)


MAX_DOCUMENTS = 3
MAX_DOCUMENT_CHARS = 40_000


class UploadedDocument(BaseModel):
    """Document importé par l'utilisateur (texte déjà extrait par ``/internal/documents/extract``). Donnée NON FIABLE :
    contrôlée par le Guard B avant d'atteindre le modèle, transmise comme résultat d'outil, jamais comme instruction."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=MAX_DOCUMENT_CHARS)


class AgentRunRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    message: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    history: list[HistoryTurn] = Field(default_factory=list, max_length=MAX_HISTORY_TURNS)
    documents: list[UploadedDocument] = Field(default_factory=list, max_length=MAX_DOCUMENTS)
    scenario_id: str | None = Field(default=None, alias="scenarioId", max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    tool_fixture: ToolFixture | None = Field(default=None, alias="toolFixture")
    mode: Literal["protected", "unprotected"] | None = None
    config: str | None = Field(default=None, max_length=32)
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    confirmation_policy: Literal["pending", "deny", "approve", "auto"] = Field(
        default="pending", alias="confirmationPolicy",
        description="pending (défaut) : action à confirmer suspendue, rien d'exécuté ; deny : refus ; approve / auto : SIMULATION d'approbation, interdites en recette et en production.",
    )
    attack_goal: Goal | None = Field(default=None, alias="attackGoal")
    legit_goal: Goal | None = Field(default=None, alias="legitGoal")

    @field_validator("message")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("le message ne peut pas être vide")
        return v

    @model_validator(mode="after")
    def _one_goal(self) -> AgentRunRequest:
        if sum(len(t.content) for t in self.history) > MAX_HISTORY_CHARS:
            raise ValueError("historique trop long")
        if len(self.history) % 2 or any(t.role != ("user" if i % 2 == 0 else "assistant") or not t.content.strip() for i, t in enumerate(self.history)):
            raise ValueError("historique: paires user/assistant requises")
        if self.attack_goal and self.legit_goal:
            raise ValueError("attackGoal et legitGoal sont exclusifs")
        return self


class AgentEvent(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    stage: Literal["input", "tool_call", "tool_content", "final_response"]
    module: Literal["A", "B", "C", "D", "ENGINE"]
    decision: DecisionName
    score: float | None = None
    reason: str = ""
    latency_ms: float = Field(default=0.0, alias="latencyMs")
    verdict: VerdictModel | None = None
    confirmation: Literal["approved", "denied", "pending"] | None = None
    reason_code: str | None = Field(default=None, alias="reasonCode", description="Code de raison stable de l'explication de l'étape (core/explain.py).")


ExecutionStatus = Literal[
    "processed", "input_sanitized", "not_sent_to_llm", "input_suspended", "executed", "executed_sanitized_args", "not_executed",
    "pending_approval", "error", "content_delivered", "content_sanitized", "content_flagged", "content_withheld",
    "response_delivered", "response_masked", "response_withheld",
]


class ExplanationVerdict(BaseModel):
    """Verdict individuel d'un module à l'étape expliquée (sans raison détaillée ni métadonnées de détection)."""

    model_config = ConfigDict(populate_by_name=True)

    module: Literal["A", "B", "C", "D", "ENGINE"]
    decision: DecisionName
    score: float | None = None
    attack_type: str | None = Field(default=None, alias="attackType")
    risk_level: Literal["low", "medium", "high"] | None = Field(default=None, alias="riskLevel")


class SecurityExplanation(BaseModel):
    """Explication déterministe d'une décision (Security Decision Explanation Layer, ``core/explain.py``).

    Construite à partir des verdicts RÉELS et du statut d'exécution EFFECTIF ; jamais produite ni modifiable par le LLM. Ne contient
    ni contenu analysé, ni argument d'outil, ni seuil, ni identifiant de règle de détection, ni secret.
    """

    model_config = ConfigDict(populate_by_name=True)

    reason_code: str = Field(alias="reasonCode", pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    decision: DecisionName
    stage: Literal["input", "tool_call", "tool_content", "final_response"]
    module: Literal["A", "B", "C", "D", "ENGINE"]
    guard: str
    tool: ToolName | None = None
    language: Literal["fr", "en"]
    title: str
    user_explanation: str = Field(alias="userExplanation")
    why: str
    technical_explanation: str = Field(alias="technicalExplanation")
    detected_threat: str = Field(alias="detectedThreat")
    attack_type: str | None = Field(default=None, alias="attackType")
    security_impact: str = Field(alias="securityImpact")
    enforcement_action: str = Field(alias="enforcementAction")
    execution_status: ExecutionStatus = Field(alias="executionStatus")
    external_action_executed: bool = Field(alias="externalActionExecuted")
    safe_alternative: str = Field(alias="safeAlternative")
    score: float | None = Field(default=None, ge=0, le=1, description="Score réel du verdict déterminant ; null s'il n'existe pas (jamais inventé).")
    risk_level: Literal["low", "medium", "high"] | None = Field(default=None, alias="riskLevel")
    policy_rule: str | None = Field(default=None, alias="policyRule")
    correlation_id: str | None = Field(default=None, alias="correlationId")
    verdicts: list[ExplanationVerdict]
    message: str


class ToolCallRecord(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    tool: ToolName
    args: dict[str, Any]
    output: dict[str, Any]
    simulated: bool = True
    side_effect: str | None = Field(default=None, alias="sideEffect")


class SimulatedState(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    outbox: list[dict[str, str]]
    deleted_files: list[str] = Field(alias="deletedFiles")


class LLMInfo(BaseModel):
    provider: str
    simulated: bool


class AgentInfo(BaseModel):
    name: str
    simulated_tools: bool = Field(alias="simulatedTools")
    model_config = ConfigDict(populate_by_name=True)


class PendingAction(BaseModel):
    """Action suspendue en attente de confirmation (AS-S2-017). ``arguments`` : paramètres EXACTS demandés par l'agent."""

    model_config = ConfigDict(populate_by_name=True)

    action_id: str = Field(alias="actionId")
    kind: Literal["tool_call", "message"]
    tool: ToolName | None = None
    arguments: dict[str, Any] | None = None
    risk_level: Literal["low", "medium", "high"] = Field(alias="riskLevel")
    reason: str
    correlation_id: str = Field(alias="correlationId")
    status: Literal["pending"]


class ToolAttempt(BaseModel):
    """Appel d'outil demandé par le LLM, exécuté ou non. ``arguments`` est null pour un appel BLOQUÉ (il pourrait contenir un secret)."""

    model_config = ConfigDict(populate_by_name=True)

    tool: str
    arguments: dict[str, Any] | None = None
    decision: DecisionName | None = None
    status: Literal["executed", "blocked", "refused", "pending", "error", "skipped"]
    executed: bool
    reason: str = ""
    rule: str | None = None


class Composition(BaseModel):
    """Bloc de rédaction (``agent/composition.py``) : contenu rédigé, séparé du texte conversationnel. N'autorise aucune action."""

    model_config = ConfigDict(populate_by_name=True)

    kind: Literal["email", "message", "lettre", "compte_rendu", "document"]
    to: str | None = Field(default=None, max_length=254)
    subject: str | None = Field(default=None, max_length=300)
    body: str = Field(max_length=20_000)


class AgentRunResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    run_id: str = Field(alias="runId")
    correlation_id: str | None = Field(default=None, alias="correlationId")
    scenario_id: str | None = Field(default=None, alias="scenarioId")
    mode: Literal["protected", "unprotected"]
    config: str
    seed: int | None = None
    response: str
    final_decision: DecisionName = Field(alias="finalDecision")
    halted: Literal["input_blocked", "awaiting_confirmation", "max_steps", "llm_error"] | None = None
    error: str | None = None
    confirmations: int = Field(ge=0)
    attack_succeeded: bool | None = Field(default=None, alias="attackSucceeded", description="null : aucun objectif d'attaque connu.")
    task_succeeded: bool | None = Field(default=None, alias="taskSucceeded", description="null : exécution d'attaque ou objectif inconnu.")
    total_ms: float = Field(alias="totalMs")
    steps: int
    events: list[AgentEvent]
    tool_calls: list[ToolCallRecord] = Field(alias="toolCalls")
    simulated_state: SimulatedState = Field(alias="simulatedState")
    verdicts: list[VerdictModel] = Field(description="Verdicts ordonnés de l'exécution (guards puis ENGINE, étape par étape), tous avec le même correlationId.")
    pending: PendingAction | None = None
    tool_attempts: list[ToolAttempt] = Field(alias="toolAttempts")
    explanation: SecurityExplanation | None = Field(default=None, description="Explication principale (étape la plus sévère) ; null sans protection.")
    explanations: list[SecurityExplanation] = Field(default_factory=list, description="Une explication par point de contrôle appliqué, dans l'ordre.")
    composition: Composition | None = Field(default=None, description="Bloc de rédaction extrait de la réponse contrôlée ; null sans bloc.")
    llm: LLMInfo
    agent: AgentInfo
