"""POST /internal/documents/extract : validation et extraction du texte d'un document importé dans le chat.

Authentification : en-tête ``X-AI-Service-Key`` (échec fermé). Le fichier est traité EN MÉMOIRE (aucune écriture disque) ; ni le
contenu ni le nom du fichier ne sont journalisés. Le texte renvoyé reste une donnée non fiable : il n'atteint le modèle qu'après le
Guard B, lors d'une exécution (``documents`` de ``/internal/agent/run``). ``sensitive`` : le Guard D (DLP) masquerait une partie du
texte ; ce drapeau informe l'utilisateur, le masquage effectif s'applique à chaque réponse.
"""
from __future__ import annotations

import base64
import binascii
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..agent.documents import MAX_BYTES, DocumentRejected, extract_document
from .security import require_service_key

router = APIRouter(prefix="/internal/documents", dependencies=[Depends(require_service_key)])
log = logging.getLogger("agentshield.api")


class ExtractRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    filename: str = Field(min_length=1, max_length=200)
    mime_type: str = Field(default="", alias="mimeType", max_length=200)
    content_base64: str = Field(alias="contentBase64", min_length=1, max_length=(MAX_BYTES * 4) // 3 + 8)


class ExtractResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    text: str
    characters: int
    truncated: bool
    sensitive: bool


@router.post("/extract", response_model=ExtractResponse, response_model_by_alias=True)
def extract(body: ExtractRequest, request: Request) -> dict:
    try:
        data = base64.b64decode(body.content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Contenu du fichier invalide.") from exc
    try:
        out = extract_document(body.filename, body.mime_type, data)
    except DocumentRejected as exc:
        log.info("document.extract rejected size=%d", len(data))
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    out["sensitive"] = _sensitive(request, out["text"])
    log.info("document.extract ok size=%d chars=%d truncated=%s", len(data), out["characters"], out["truncated"])
    return out


def _sensitive(request: Request, text: str) -> bool:
    guard = (getattr(request.app.state, "guards", None) or {}).get("D")
    if guard is None:
        return False
    try:
        verdict = guard.check({"text": text, "channel": "final_response"})
    except Exception:  # noqa: BLE001 - simple information : le Guard D s'applique de toute façon à chaque réponse
        return False
    return verdict.cleaned is not None and verdict.cleaned != text
