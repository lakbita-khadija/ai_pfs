"""Appels REST Google bornés : jeton OAuth, pas de redirection, taille de réponse limitée, un seul nouvel essai après 401."""
from __future__ import annotations

import json
from typing import Any

import httpx

from .google_auth import GoogleAuthError, GoogleCredentials, shared_credentials

MAX_RESPONSE_BYTES = 4_000_000


class GoogleAPIError(Exception):
    """Erreur d'appel Google. Le message est destiné au modèle : jamais de jeton ni de contenu de réponse brut."""


class GoogleAPI:
    def __init__(self, base_url: str, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, timeout: float = 15) -> None:
        self.base_url = base_url
        self.credentials = credentials or shared_credentials()
        self.transport = transport
        self.timeout = timeout

    def request(self, method: str, path: str, *, params: dict[str, Any] | None = None, json_body: Any = None,
                content: bytes | None = None, headers: dict[str, str] | None = None, max_bytes: int = MAX_RESPONSE_BYTES) -> httpx.Response:
        for attempt in range(2):
            try:
                token = self.credentials.access_token()
            except GoogleAuthError as exc:
                raise GoogleAPIError(str(exc)) from exc
            h = {"Authorization": "Bearer " + token, **(headers or {})}
            try:
                with httpx.Client(base_url=self.base_url, timeout=self.timeout, trust_env=False, follow_redirects=False, transport=self.transport) as client:
                    with client.stream(method, path, params=params, json=json_body, content=content, headers=h) as response:
                        data = bytearray()
                        for chunk in response.iter_bytes():
                            data.extend(chunk)
                            if len(data) > max_bytes:
                                raise GoogleAPIError("réponse Google trop volumineuse")
                        status = response.status_code
                        resp_headers = response.headers
            except httpx.HTTPError as exc:
                raise GoogleAPIError(f"service Google injoignable ({type(exc).__name__})") from exc
            if status == 401 and attempt == 0:
                self.credentials.invalidate()
                continue
            if status == 404:
                raise GoogleAPIError("ressource Google introuvable")
            if status in (401, 403):
                raise GoogleAPIError(f"accès Google refusé (HTTP {status}) : vérifier les autorisations (scopes) du compte de test")
            if status >= 400:
                raise GoogleAPIError(f"erreur du service Google (HTTP {status})")
            # iter_bytes() a DÉJÀ décompressé le corps : sans Content-Encoding (et avec une longueur juste), sinon httpx tente de le
            # décompresser une seconde fois (zlib « incorrect header check » sur toute réponse gzip de Google).
            kept = {k: v for k, v in resp_headers.items() if k.lower() not in {"content-encoding", "content-length", "transfer-encoding"}}
            return httpx.Response(status, headers=kept, content=bytes(data))
        raise GoogleAPIError("accès Google refusé (HTTP 401)")

    def get_json(self, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.request("GET", path, **kwargs)
        try:
            data = json.loads(response.content)
        except ValueError as exc:
            raise GoogleAPIError("réponse Google illisible") from exc
        if not isinstance(data, dict):
            raise GoogleAPIError("réponse Google inattendue")
        return data
