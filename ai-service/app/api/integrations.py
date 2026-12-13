"""``GET /internal/integrations`` : état RÉEL des intégrations Google (Gmail, Drive, Agenda), sans aucun secret.

* Sans ``probe`` : configuration seulement (fournisseur choisi, fichier d'identifiants présent et lisible, périmètres OAuth
  autorisés). Un service configuré n'est JAMAIS annoncé « connecté » sur cette seule base : son statut est ``NOT_VERIFIED``.
* ``probe=true`` : un appel Google en LECTURE SEULE et minimal par service (aucune donnée renvoyée), avec délai court.
  ``CONNECTED`` uniquement si cet appel réussit ; le résultat (et son horodatage) est mémorisé pour les lectures suivantes.

Jamais renvoyés : jeton, client_secret, refresh_token, adresse de l'expéditeur, contenu de boîte ou de fichier.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Request

from ..integrations.google_api import GoogleAPI, GoogleAPIError
from ..integrations.google_auth import DEFAULT_TOKEN_FILE, MAX_FILE_BYTES, GoogleAuthError, shared_credentials
from .security import require_service_key

router = APIRouter(prefix="/internal", dependencies=[Depends(require_service_key)])
_lock = threading.Lock()

# (libellé, variable, valeur attendue, préfixe des périmètres, base REST, chemin de la sonde en lecture, paramètres)
SERVICES: dict[str, tuple[str, str, str, str, str, str, dict[str, Any]]] = {
    "gmail": ("Gmail", "AGENT_MAIL_PROVIDER", "gmail", "gmail", "https://gmail.googleapis.com/gmail/v1/", "users/me/labels", {}),
    "drive": ("Google Drive", "AGENT_DRIVE_PROVIDER", "gdrive", "drive", "https://www.googleapis.com/drive/v3/", "files",
              {"pageSize": 1, "fields": "files(id)"}),
    "calendar": ("Google Agenda", "AGENT_CALENDAR_PROVIDER", "gcal", "calendar", "https://www.googleapis.com/calendar/v3/",
                 "calendars/primary/events", {"maxResults": 1, "singleEvents": "true"}),
}
DEFAULTS = {"AGENT_MAIL_PROVIDER": "lab", "AGENT_DRIVE_PROVIDER": "off", "AGENT_CALENDAR_PROVIDER": "off"}
SAFE_PROVIDER = {"gmail", "lab", "gdrive", "gcal", "off"}


def _credentials() -> tuple[str, list[str]]:
    """(« present » | « missing » | « invalid », périmètres OAuth courts). Lit le fichier monté sans jamais en renvoyer le contenu."""
    path = Path(os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE))
    if not path.is_file():
        return ("missing", [])
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            return ("invalid", [])
        info = json.loads(raw)
    except (OSError, ValueError):
        return ("invalid", [])
    if not isinstance(info, dict) or not info.get("refresh_token"):
        return ("invalid", [])
    scopes = info.get("scopes") or []
    if isinstance(scopes, str):
        scopes = scopes.split()
    short = sorted({str(s).rsplit("/", 1)[-1] for s in scopes if isinstance(s, str)})[:20]
    return ("present", short)


def _probe(base: str, path: str, params: dict[str, Any]) -> tuple[str, str, float]:
    started = time.perf_counter()
    try:
        GoogleAPI(base, shared_credentials(), timeout=6).request("GET", path, params=params, max_bytes=200_000)
        return ("CONNECTED", "Appel de lecture Google réussi.", (time.perf_counter() - started) * 1000)
    except (GoogleAPIError, GoogleAuthError) as exc:  # messages déjà sans secret
        return ("ERROR", str(exc)[:200], (time.perf_counter() - started) * 1000)
    except httpx.HTTPError as exc:
        return ("ERROR", f"service Google injoignable ({type(exc).__name__})", (time.perf_counter() - started) * 1000)


def integrations_state(app, probe: bool = False) -> dict[str, Any]:
    real = os.getenv("AGENT_REAL_TOOLS") == "true"
    credentials, scopes = _credentials()
    last: dict[str, dict[str, Any]] = getattr(app.state, "integrations_last", {}) or {}
    items = []
    for key, (label, env, expected, prefix, base, path, params) in SERVICES.items():
        provider = os.getenv(env, DEFAULTS[env]).strip().lower()
        enabled = real and provider == expected
        item: dict[str, Any] = {
            "id": key, "label": label, "enabled": enabled, "provider": provider if provider in SAFE_PROVIDER else "other",
            "credentials": credentials, "scopes": [s for s in scopes if s.startswith(prefix)],
            "status": "NOT_CONFIGURED", "detail": None, "checkedAt": None, "latencyMs": None,
        }
        if not real:
            item["detail"] = "Outils réels désactivés (AGENT_REAL_TOOLS != true)."
        elif not enabled:
            item["detail"] = f"{env}={provider} : service non activé."
        elif credentials != "present":
            item["status"] = "ERROR"
            item["detail"] = "Identifiants OAuth absents ou invalides : lancer scripts/google_oauth_setup.py."
        elif probe:
            status, detail, ms = _probe(base, path, params)
            item.update(status=status, detail=detail, latencyMs=round(ms, 1), checkedAt=datetime.now(timezone.utc).isoformat(timespec="seconds"))
            with _lock:
                last[key] = {k: item[k] for k in ("status", "detail", "latencyMs", "checkedAt")}
        elif key in last:
            item.update(last[key])
        else:
            item["status"] = "NOT_VERIFIED"
            item["detail"] = "Configuré, connexion non vérifiée."
        items.append(item)
    app.state.integrations_last = last
    allow = [a for a in os.getenv("AGENT_SEND_ALLOWLIST", "").split(",") if a.strip()]
    return {
        "realTools": real,
        "items": items,
        "restrictions": {
            "sendAllowlist": bool(allow), "sendAllowlistSize": len(allow),
            "senderConfigured": bool(os.getenv("AGENT_MAIL_SENDER", "").strip()),
            "driveFolderRestricted": bool(os.getenv("AGENT_DRIVE_FOLDER_ID", "").strip()),
            "humanApprovalForWrites": True,
            "phishingGuard": os.getenv("AGENT_PHISHING_GUARD", "on").strip().lower() != "off",
        },
    }


@router.get("/integrations")
def integrations(request: Request, probe: bool = False) -> dict:
    return integrations_state(request.app, probe=probe)
