"""Connecteur Google Drive de l'agent réel : lister, lire (Docs, Sheets, Slides, PDF, texte), déposer un fichier texte.

Scopes : ``drive.readonly`` (lister/lire) et ``drive.file`` (déposer). Si ``AGENT_DRIVE_FOLDER_ID`` est défini, l'agent est
confiné à ce dossier : la liste n'en sort pas, la lecture d'un fichier hors dossier est refusée et les dépôts y sont créés.
Aucune suppression ni modification de fichier existant n'est possible. Le contenu lu est une donnée NON FIABLE (Guard B).
"""
from __future__ import annotations

import io
import json
import os
import re
import secrets
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials

DRIVE_BASE = "https://www.googleapis.com/"
FILE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
FILE_NAME = re.compile(r"^[^/\\\x00-\x1f]{1,120}$")
MAX_TEXT = 256_000
MAX_DOWNLOAD = 3_000_000
MAX_LIST = 20
MAX_PDF_PAGES = 30
EXPORTS = {
    "application/vnd.google-apps.document": "text/plain",
    "application/vnd.google-apps.spreadsheet": "text/csv",
    "application/vnd.google-apps.presentation": "text/plain",
}
TEXT_TYPES = {"application/json", "application/xml", "text/csv", "text/markdown", "text/plain", "text/html"}
UPLOAD_TYPES = {".txt": "text/plain", ".md": "text/markdown", ".csv": "text/csv", ".json": "application/json"}
FIELDS = "id,name,mimeType,modifiedTime,size,parents,webViewLink"


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def check_file_id(ident: str) -> str:
    if not isinstance(ident, str) or not FILE_ID.fullmatch(ident):
        raise GoogleAPIError("identifiant de fichier Drive invalide")
    return ident


class DriveClient:
    def __init__(self, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, folder_id: str | None = None) -> None:
        self.api = GoogleAPI(DRIVE_BASE, credentials, transport)
        folder = folder_id if folder_id is not None else os.getenv("AGENT_DRIVE_FOLDER_ID", "")
        self.folder_id = check_file_id(folder) if folder else None

    def list_files(self, query: str | None = None, max_results: int = 10) -> list[dict[str, Any]]:
        q = ["trashed = false"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        if query:
            q.append(f"name contains '{_quote(query[:100])}'")
        data = self.api.get_json("drive/v3/files", params={"q": " and ".join(q), "pageSize": max(1, min(int(max_results), MAX_LIST)),
                                                            "fields": f"files({FIELDS})", "orderBy": "modifiedTime desc"})
        return [{k: f.get(k) for k in ("id", "name", "mimeType", "modifiedTime", "size", "webViewLink")} for f in data.get("files") or []]

    def metadata(self, file_id: str) -> dict[str, Any]:
        return self.api.get_json("drive/v3/files/" + check_file_id(file_id), params={"fields": FIELDS})

    def read_file(self, file_id: str) -> dict[str, Any]:
        meta = self.metadata(file_id)
        if self.folder_id and self.folder_id not in (meta.get("parents") or []):
            raise GoogleAPIError("fichier hors du dossier Drive autorisé pour l'agent")
        mime = str(meta.get("mimeType") or "")
        path = "drive/v3/files/" + check_file_id(file_id)
        if mime in EXPORTS:
            raw = self.api.request("GET", path + "/export", params={"mimeType": EXPORTS[mime]}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        elif mime == "application/pdf":
            from pypdf import PdfReader

            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            reader = PdfReader(io.BytesIO(raw))
            if len(reader.pages) > MAX_PDF_PAGES:
                raise GoogleAPIError(f"PDF trop long (plus de {MAX_PDF_PAGES} pages)")
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
        elif mime.startswith("text/") or mime in TEXT_TYPES:
            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        else:
            raise GoogleAPIError("format de fichier Drive non pris en charge (Docs, Sheets, Slides, PDF ou texte)")
        return {"id": meta.get("id"), "name": meta.get("name"), "mimeType": mime, "content": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT}

    def upload_text(self, name: str, content: str) -> dict[str, Any]:
        if not FILE_NAME.fullmatch(name or "") or name.strip() in {".", ".."}:
            raise GoogleAPIError("nom de fichier invalide")
        ext = os.path.splitext(name)[1].lower()
        if ext not in UPLOAD_TYPES:
            raise GoogleAPIError("seuls les fichiers .txt, .md, .csv et .json peuvent être déposés")
        meta: dict[str, Any] = {"name": name, "mimeType": UPLOAD_TYPES[ext]}
        if self.folder_id:
            meta["parents"] = [self.folder_id]
        boundary = "agentshield-" + secrets.token_hex(16)  # aléatoire : le contenu ne peut pas fermer la partie
        body = (
            f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
            f"--{boundary}\r\nContent-Type: {UPLOAD_TYPES[ext]}; charset=UTF-8\r\n\r\n{content}\r\n--{boundary}--\r\n"
        ).encode()
        response = self.api.request("POST", "upload/drive/v3/files", params={"uploadType": "multipart", "fields": "id,name,webViewLink"},
                                    content=body, headers={"Content-Type": f"multipart/related; boundary={boundary}"}, max_bytes=100_000)
        data = json.loads(response.content or b"{}")
        return {"id": data.get("id"), "name": data.get("name"), "webViewLink": data.get("webViewLink")}
