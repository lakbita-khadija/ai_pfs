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
from ..agent.service import PolicyUnavailableError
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
