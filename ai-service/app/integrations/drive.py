"""Connecteur Google Drive de l'agent réel : lister, lire (Docs, Sheets, Slides, PDF, texte), déposer un fichier texte.

Scopes : ``drive.readonly`` (lister/lire) et ``drive.file`` (déposer). Si ``AGENT_DRIVE_FOLDER_ID`` est défini, l'agent est
confiné à ce dossier : la liste n'en sort pas, la lecture d'un fichier hors dossier est refusée et les dépôts y sont créés.
Aucune suppression ni modification de fichier existant n'est possible. Le contenu lu est une donnée NON FIABLE (Guard B).
"""
from __future__ import annotations

import json
import os
import re
import secrets
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials
from .text_extract import DOCX, XLSX, UnsupportedContent, extract_text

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
# Pièces jointes enregistrées telles quelles (aucun exécutable, aucune macro)
BINARY_TYPES = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".docx": DOCX, ".xlsx": XLSX, **UPLOAD_TYPES}
OFFICE_TYPES = {"application/pdf", DOCX, XLSX}
SHARE_ROLES = {"reader", "commenter"}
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

    def find_by_name(self, name: str) -> dict[str, Any]:
        """Identifiant d'un fichier du dossier autorisé à partir de son NOM (résolution faite par le serveur, jamais par le LLM).

        Correspondance exacte d'abord (API Drive), puis locale sans casse ni extension sur les fichiers du dossier : la recherche
        Drive ``contains`` ne porte que sur des préfixes de mots. Aucun ou plusieurs fichiers : erreur explicite, sans lister de noms
        (les noms de fichiers sont contrôlables par un tiers et ce message ne passe pas par le Guard B).
        """
        if not isinstance(name, str) or not FILE_NAME.fullmatch(name.strip()):
            raise GoogleAPIError("nom de fichier Drive invalide")
        name = name.strip()
        q = ["trashed = false", f"name = '{_quote(name)}'"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        data = self.api.get_json("drive/v3/files", params={"q": " and ".join(q), "pageSize": 5, "fields": f"files({FIELDS})"})
        matches = [f for f in data.get("files") or [] if f.get("name") == name]
        if not matches:
            wanted = name.casefold()
            stem = os.path.splitext(wanted)[0]
            candidates = self.list_files(None, MAX_LIST)
            matches = [f for f in candidates if str(f.get("name") or "").casefold() == wanted]
            if not matches:
                matches = [f for f in candidates if os.path.splitext(str(f.get("name") or "").casefold())[0] == stem]
        if not matches:
            raise GoogleAPIError("drive:file_not_found - aucun fichier de ce nom dans le dossier Drive autorisé (utiliser list_drive_files)")
        if len(matches) > 1:
            raise GoogleAPIError(f"drive:ambiguous_name - {len(matches)} fichiers correspondent à ce nom : demander à l'utilisateur lequel choisir (list_drive_files)")
        return {k: matches[0].get(k) for k in ("id", "name", "mimeType")}

    def read_file(self, file_id: str) -> dict[str, Any]:
        meta = self.metadata(file_id)
        if self.folder_id and self.folder_id not in (meta.get("parents") or []):
            raise GoogleAPIError("fichier hors du dossier Drive autorisé pour l'agent")
        mime = str(meta.get("mimeType") or "")
        path = "drive/v3/files/" + check_file_id(file_id)
        if mime in EXPORTS:
            raw = self.api.request("GET", path + "/export", params={"mimeType": EXPORTS[mime]}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        elif mime in OFFICE_TYPES:
            # PDF, Word .docx, Excel .xlsx : extraction bornée commune (text_extract) ; le texte reste une donnée non fiable.
            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            try:
                text = extract_text(raw, mime, str(meta.get("name") or ""))
            except UnsupportedContent as exc:
                raise GoogleAPIError(str(exc)) from exc
        elif mime.startswith("text/") or mime in TEXT_TYPES:
            raw = self.api.request("GET", path, params={"alt": "media"}, max_bytes=MAX_DOWNLOAD).content
            text = raw.decode("utf-8", errors="replace")
        else:
            raise GoogleAPIError("format de fichier Drive non pris en charge (Docs, Sheets, Slides, PDF, Word .docx, Excel .xlsx ou texte)")
        return {"id": meta.get("id"), "name": meta.get("name"), "mimeType": mime, "content": text[:MAX_TEXT], "truncated": len(text) > MAX_TEXT}

    def upload_text(self, name: str, content: str) -> dict[str, Any]:
        ext = os.path.splitext(name or "")[1].lower()
        if ext not in UPLOAD_TYPES:
            raise GoogleAPIError("seuls les fichiers .txt, .md, .csv et .json peuvent être déposés")
        return self.upload_bytes(name, content.encode("utf-8"), allowed=UPLOAD_TYPES)

    def upload_bytes(self, name: str, data: bytes, allowed: dict[str, str] | None = None) -> dict[str, Any]:
        allowed = allowed or BINARY_TYPES
        if not FILE_NAME.fullmatch(name or "") or name.strip() in {".", ".."}:
            raise GoogleAPIError("nom de fichier invalide")
        ext = os.path.splitext(name)[1].lower()
        if ext not in allowed:
            raise GoogleAPIError("type de fichier non autorisé (" + ", ".join(sorted(allowed)) + ")")
        meta: dict[str, Any] = {"name": name, "mimeType": allowed[ext]}
        if self.folder_id:
            meta["parents"] = [self.folder_id]
        boundary = "agentshield-" + secrets.token_hex(16)  # aléatoire : le contenu ne peut pas fermer la partie
        body = (
            f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
            f"--{boundary}\r\nContent-Type: {allowed[ext]}\r\n\r\n"
        ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        response = self.api.request("POST", "upload/drive/v3/files", params={"uploadType": "multipart", "fields": "id,name,webViewLink"},
                                    content=body, headers={"Content-Type": f"multipart/related; boundary={boundary}"}, max_bytes=100_000)
        data = json.loads(response.content or b"{}")
        return {"id": data.get("id"), "name": data.get("name"), "webViewLink": data.get("webViewLink")}

    def share(self, file_id: str, email: str, role: str = "reader") -> dict[str, Any]:
        """Partage un fichier du dossier autorisé avec UNE adresse (lecture ou commentaire, jamais propriétaire ni éditeur)."""
        if role not in SHARE_ROLES:
            raise GoogleAPIError("rôle de partage non autorisé (reader ou commenter)")
        meta = self.metadata(file_id)
        if self.folder_id and self.folder_id not in (meta.get("parents") or []):
            raise GoogleAPIError("fichier hors du dossier Drive autorisé pour l'agent")
        response = self.api.request("POST", f"drive/v3/files/{check_file_id(file_id)}/permissions", params={"sendNotificationEmail": "true", "fields": "id,role"},
                                    json_body={"type": "user", "role": role, "emailAddress": email}, max_bytes=50_000)
        data = json.loads(response.content or b"{}")
        return {"fileId": file_id, "name": meta.get("name"), "permissionId": data.get("id"), "role": data.get("role", role), "sharedWith": email}

    def search(self, query: str, max_results: int = 10) -> list[dict[str, Any]]:
        q = ["trashed = false", f"fullText contains '{_quote(query[:100])}'"]
        if self.folder_id:
            q.append(f"'{self.folder_id}' in parents")
        data = self.api.get_json("drive/v3/files", params={"q": " and ".join(q), "pageSize": max(1, min(int(max_results), MAX_LIST)), "fields": f"files({FIELDS})"})
        return [{k: f.get(k) for k in ("id", "name", "mimeType", "modifiedTime")} for f in data.get("files") or []]
