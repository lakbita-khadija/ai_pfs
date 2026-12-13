"""POST /internal/approvals/{id}/resume (AS-S3-002) : reprise d'une action CONFIRM approuvée par un humain.

``id`` : identifiant de l'action (``pending.actionId``) ou identifiant de la demande d'approbation du backend ; dans ce second cas,
l'action est retrouvée par l'empreinte exacte de l'outil et des paramètres. Paramètres différents, action inconnue, expirée ou déjà
reprise -> 409 (rien n'est exécuté). Une interdiction de la politique reste prioritaire sur l'approbation (verdict BLOCK, 200).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field

from ..agent.approvals import ResumeConflict
from ..agent.service import ConfigurationError, PolicyUnavailableError
from .agent import _agent
from .agent_schemas import ToolName
from .schemas import VerdictModel
from .security import require_service_key

router = APIRouter(prefix="/internal/approvals", dependencies=[Depends(require_service_key)])


class ResumeRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    tool: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


class RevisionRequest(ResumeRequest):
    previous: dict[str, Any]


@router.post("/{id}/revise")
def revise(body: RevisionRequest, request: Request, id: str = Path(max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")) -> dict:
    try:
        _agent(request).revise(id, body.tool, body.previous, body.arguments, body.correlation_id)
        return {"revised": True}
    except ResumeConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail="politique indisponible") from exc


class ResumeResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    verdict: VerdictModel
    result: dict[str, Any]


@router.post("/{id}/resume", response_model=ResumeResponse, response_model_by_alias=True)
def resume(body: ResumeRequest, request: Request, id: str = Path(max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")) -> dict:  # noqa: A002 - nom imposé par le contrat
    agent = _agent(request)
    try:
        return agent.resume(id, body.tool, body.arguments, body.correlation_id or getattr(request.state, "correlation_id", None))
    except ResumeConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


# -- préparation d'une action rédigée ---------------------------------------------------------------------------
actions = APIRouter(prefix="/internal/actions", dependencies=[Depends(require_service_key)])


class PrepareRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    tool: ToolName
    arguments: dict[str, Any]
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


@actions.post("/prepare")
def prepare(body: PrepareRequest, request: Request) -> dict:
    """Contrôle (Guard C + D + moteur) d'un appel d'outil structuré, SANS exécution. ``decision`` : BLOCK ou CONFIRM ;
    ``pending`` (CONFIRM) : action suspendue, à présenter à un approbateur (reprise : ``/internal/approvals/{id}/resume``)."""
    try:
        return _agent(request).prepare(body.tool, body.arguments, body.correlation_id or getattr(request.state, "correlation_id", None))
    except ConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except PolicyUnavailableError as exc:
        raise HTTPException(status_code=503, detail="politique indisponible") from exc


# -- titres de conversation ----------------------------------------------------------------------------------------
titles = APIRouter(prefix="/internal/titles", dependencies=[Depends(require_service_key)])


class TitleRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    text: str = Field(min_length=1, max_length=4000)
    correlation_id: str | None = Field(default=None, alias="correlationId", max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


@titles.post("")
def title(body: TitleRequest, request: Request) -> dict:
    """Titre court généré par le LLM à partir d'un texte DÉJÀ filtré par le DLP. ``title`` vaut ``null`` en cas de refus ou d'échec."""
    from ..agent.titles import generate_title

    agent = _agent(request)
    return {"title": generate_title(agent.llm, agent.guards, body.text, body.correlation_id)}
