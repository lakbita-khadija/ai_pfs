"""``GET /internal/health`` (clé de service requise, AS-S1-008) et ``GET /health`` (public, healthcheck Docker)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, Request

from ..core.policy import PolicyStore
from .security import require_service_key

VERSION = "1.1.0"
protected = APIRouter(prefix="/internal", dependencies=[Depends(require_service_key)])
public = APIRouter()


def health_body(app: FastAPI) -> dict:
    degraded = {m: bool(g.degraded) for m, g in app.state.guards.items()}
    body: dict = {"status": "ok", "degraded": degraded, "version": VERSION, "agent": {"available": app.state.agent is not None, **app.state.llm_info}}
    if app.state.llm_error:
        body["agent"]["error"] = "configuration du LLM invalide"
    policy = app.state.policy
    if isinstance(policy, PolicyStore):
        body["policy"] = {"sha256": policy.digest[:12], "reloadFailed": policy.last_error is not None}  # empreinte courte, jamais le contenu
    if app.state.stub:
        body["stub"] = True
    return body


@protected.get("/health")
def internal_health(request: Request) -> dict:
    """État du service pour le backend (appel authentifié : sans clé, 401).

    Ajoute le nom du modèle LLM configuré (ex. « ministral-3:14b ») : ni clé, ni URL, ni prompt. Il n'est pas
    publié par le healthcheck public du conteneur.
    """
    body = health_body(request.app)
    settings = getattr(request.app.state, "settings", None)
    model = getattr(getattr(settings, "llm", None), "model", "") or ""
    if model and not body["agent"].get("simulated", True):
        body["agent"]["model"] = model[:80]
    # Modèle d'embeddings du Guard C (cohérence action / demande) : nom et fournisseur seulement, jamais d'URL.
    if settings is not None:
        emb = (getattr(settings, "coherence_embedding_model", "") or "")[:80]
        body["embeddings"] = {"provider": (getattr(settings, "coherence_embedding_provider", "") or "")[:40] or None,
                              "model": emb or None, "fallback": None if emb else "lexical"}
    return body


@protected.get("/policy")
def internal_policy(request: Request) -> dict:
    policy = request.app.state.policy
    policy = policy.get() if isinstance(policy, PolicyStore) else policy
    # Do not disclose canary values or arbitrary parameter rules to browsers.
    return policy.model_dump(mode="json", include={"thresholds": True, "tools": True,
        "output": {"mask_patterns", "on_secret_detected", "on_canary_in_outgoing_tool"}})


@public.get("/health")
def container_health(request: Request) -> dict:
    """Healthcheck du conteneur (Docker Compose, sans clé : n'expose aucun secret)."""
    return health_body(request.app)
