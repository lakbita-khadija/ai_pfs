"""Identifiants OAuth Google de l'agent réel (Gmail + Drive), avec renouvellement automatique du jeton d'accès.

Le fichier ``token.json`` est produit UNE fois par ``scripts/google_oauth_setup.py`` (consentement dans le navigateur) puis monté
en lecture seule dans le conteneur (``/run/agentshield/google/token.json`` par défaut, variable ``GOOGLE_TOKEN_FILE``). Il
contient ``client_id``, ``client_secret``, ``refresh_token`` et ``token_uri`` (format ``google.oauth2.credentials.Credentials.to_json``).

* Le jeton d'accès est renouvelé en mémoire avant expiration : le fichier monté n'est jamais réécrit.
* Aucun jeton n'est journalisé ni transmis au LLM ; les erreurs ne citent que leur type.
* Compatibilité : sans ``token.json``, l'ancien jeton court ``/run/agentshield/gmail-token`` (sans renouvellement) est utilisé.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

DEFAULT_TOKEN_FILE = "/run/agentshield/google/token.json"
LEGACY_TOKEN_FILE = "/run/agentshield/gmail-token"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
REFRESH_MARGIN_S = 120
MAX_FILE_BYTES = 16_384


class GoogleAuthError(Exception):
    """Identifiants Google absents, illisibles ou refusés. Le message ne contient jamais de secret."""


@dataclass
class _Token:
    value: str
    expires_at: float  # horodatage (time.time) ; 0 : inconnu


class GoogleCredentials:
    """Fournit un jeton d'accès valide. ``transport`` : transport httpx injecté (tests)."""

    def __init__(self, token_file: str | os.PathLike[str] | None = None, legacy_file: str | os.PathLike[str] | None = None,
                 transport: httpx.BaseTransport | None = None, clock=time.time) -> None:
        self.token_file = Path(token_file or os.getenv("GOOGLE_TOKEN_FILE", DEFAULT_TOKEN_FILE))
        self.legacy_file = Path(legacy_file or LEGACY_TOKEN_FILE)
        self._transport = transport
        self._clock = clock
        self._lock = threading.Lock()
        self._token: _Token | None = None
        self._info: dict | None = None

    # -- lecture des fichiers -----------------------------------------------------------------------
    def _load_info(self) -> dict | None:
        if self._info is not None:
            return self._info
        if not self.token_file.is_file():
            return None
        raw = self.token_file.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise GoogleAuthError("fichier d'identifiants Google trop volumineux")
        try:
            info = json.loads(raw)
        except ValueError as exc:
            raise GoogleAuthError("fichier d'identifiants Google illisible (JSON invalide)") from exc
        if not isinstance(info, dict):
            raise GoogleAuthError("fichier d'identifiants Google invalide")
        self._info = info
        return info

    def _legacy(self) -> str:
        try:
            value = self.legacy_file.read_text().strip()
        except OSError as exc:
            raise GoogleAuthError("identifiants Google indisponibles : lancer scripts/google_oauth_setup.py") from exc
        if not value or len(value) > 8192:
            raise GoogleAuthError("jeton Google invalide")
        return value

    @staticmethod
    def _expiry(info: dict) -> float:
        expiry = info.get("expiry")
        if not isinstance(expiry, str) or not expiry:
            return 0.0
        from datetime import datetime, timezone

        try:
            dt = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
        except ValueError:
            return 0.0
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()

    # -- renouvellement ----------------------------------------------------------------------------
    def _refresh(self, info: dict) -> _Token:
        missing = [k for k in ("client_id", "client_secret", "refresh_token") if not info.get(k)]
        if missing:
            raise GoogleAuthError("identifiants Google incomplets (refresh_token absent) : relancer scripts/google_oauth_setup.py")
        token_uri = info.get("token_uri") or GOOGLE_TOKEN_URI
        if token_uri != GOOGLE_TOKEN_URI:
            raise GoogleAuthError("token_uri inattendu dans le fichier d'identifiants")
        data = {"client_id": info["client_id"], "client_secret": info["client_secret"], "refresh_token": info["refresh_token"], "grant_type": "refresh_token"}
        try:
            with httpx.Client(timeout=10, trust_env=False, follow_redirects=False, transport=self._transport) as client:
                response = client.post(token_uri, data=data)
        except httpx.HTTPError as exc:
            raise GoogleAuthError(f"renouvellement du jeton Google impossible ({type(exc).__name__})") from exc
        if response.status_code != 200:
            raise GoogleAuthError(f"renouvellement du jeton Google refusé (HTTP {response.status_code}) : relancer scripts/google_oauth_setup.py")
        body = response.json()
        value = body.get("access_token")
        if not isinstance(value, str) or not value:
            raise GoogleAuthError("réponse de renouvellement Google invalide")
        expires_in = body.get("expires_in")
        expires_at = self._clock() + float(expires_in) if isinstance(expires_in, (int, float)) else self._clock() + 3000
        return _Token(value, expires_at)

    def access_token(self) -> str:
        with self._lock:
            now = self._clock()
            if self._token and (self._token.expires_at == 0 or self._token.expires_at - REFRESH_MARGIN_S > now):
                return self._token.value
            info = self._load_info()
            if info is None:
                return self._legacy()
            if self._token is None and info.get("token") and self._expiry(info) - REFRESH_MARGIN_S > now:
                self._token = _Token(str(info["token"]), self._expiry(info))
                return self._token.value
            self._token = self._refresh(info)
            return self._token.value

    def invalidate(self) -> None:
        """Après un 401 : force un renouvellement au prochain appel."""
        with self._lock:
            self._token = None


_shared: GoogleCredentials | None = None
_shared_lock = threading.Lock()


def shared_credentials() -> GoogleCredentials:
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = GoogleCredentials()
        return _shared
