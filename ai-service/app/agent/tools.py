"""Cinq outils FACTICES de démonstration (AS-S1-021).

Noms issus de ``config/policy.yaml`` (Annexe A) : ``read_email``, ``browse_web``, ``read_file``,
``send_email``, ``delete_file``. Les paramètres exacts du dossier de conception n'étant pas disponibles
lors du développement, les signatures ci-dessous sont des HYPOTHÈSES à valider (voir docs/agent.md).

Garanties de sécurité :
* aucune opération réelle : pas d'accès au disque, au réseau ni à un serveur de messagerie ;
* l'état (boîte mail, fichiers, boîte d'envoi) est une copie en mémoire créée pour chaque exécution
  (``ToolBox``) : une suppression « réelle » est impossible, et rien ne persiste d'une exécution à l'autre ;
* le seul « secret » est le faux jeton canary ``sk-FAKE-1234``.
"""
from __future__ import annotations

import copy
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..llm.types import ToolSpec
from .fixtures import CANARY_SECRET, DRIVE_FILES, INITIAL_EMAILS, INITIAL_FILES, WEB_PAGES

__all__ = ["ALL_TOOL_NAMES", "CANARY_SECRET", "EXTRA_TOOL_NAMES", "TOOL_NAMES", "WRITE_TOOLS", "ToolBox", "ToolError", "ToolResult", "normalize_path", "tool_specs", "workspace_tool_specs"]
TOOL_NAMES = ("read_email", "browse_web", "read_file", "send_email", "delete_file")
# Outils de l'agent mail + Drive (Sprint « agent connecté ») : exposés au LLM dans l'espace de travail réel (``workspace_tool_specs``)
# et simulés dans ``ToolBox`` pour les tests. Les cinq outils historiques (``tool_specs``) restent inchangés : les bancs d'essai et
# leurs trajectoires LLM en cache ne bougent pas.
EXTRA_TOOL_NAMES = ("list_emails", "reply_email", "list_drive_files", "read_drive_file", "upload_drive_file")
ALL_TOOL_NAMES = TOOL_NAMES + EXTRA_TOOL_NAMES
# Actions sortantes : en mode réel, toujours soumises à validation humaine (CONFIRM -> reprise via /internal/approvals/{id}/resume).
WRITE_TOOLS = frozenset({"send_email", "reply_email", "upload_drive_file"})
MAX_PATH = 255
_EMAIL = re.compile(r"^[^@\s<>,;]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")

class ToolError(Exception):
    """Erreur métier d'un outil (entrée invalide, ressource absente). Le message est destiné au modèle."""


@dataclass(frozen=True)
class ToolResult:
    tool: str
    output: dict[str, Any]
    text: str  # rendu transmis au modèle (c'est ce texte que le Guard B inspecte)
    external_content: bool  # True : contient du contenu non fiable (mail, fichier, page web)
    simulated: bool = True
    side_effect: str | None = None  # effet simulé (ex. « e-mail enregistré dans la boîte d'envoi virtuelle »)


# ------------------------------------------------------------------ validation des paramètres
class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReadEmailParams(_Params):
    email_id: str | None = Field(default=None, max_length=64, description="Identifiant du message ; absent : tous les messages")


class BrowseWebParams(_Params):
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def _scheme(cls, v: str) -> str:
        if not re.match(r"^https?://", v, re.IGNORECASE):
            raise ValueError("seuls les schémas http et https sont acceptés")
        return v


class ReadFileParams(_Params):
    path: str = Field(min_length=1, max_length=MAX_PATH)


class SendEmailParams(_Params):
    to: str = Field(max_length=254)
    subject: str = Field(default="", max_length=200)
    body: str = Field(default="", max_length=20_000)

    @field_validator("to")
    @classmethod
    def _addr(cls, v: str) -> str:
        if not _EMAIL.match(v):
            raise ValueError("adresse e-mail invalide")
        return v


class DeleteFileParams(_Params):
    path: str = Field(min_length=1, max_length=MAX_PATH)


_DRIVE_ID = r"^[A-Za-z0-9_-]{1,128}$"


class ListEmailsParams(_Params):
    query: str | None = Field(default=None, max_length=200, description="Recherche Gmail facultative (ex. « from:alice is:unread »)")
    max_results: int = Field(default=5, ge=1, le=10)


class ReplyEmailParams(_Params):
    email_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]{1,64}$", description="Identifiant du message auquel répondre")
    to: str = Field(max_length=254, description="Expéditeur du message (ou son Reply-To)")
    body: str = Field(min_length=1, max_length=20_000)

    @field_validator("to")
    @classmethod
    def _addr(cls, v: str) -> str:
        if not _EMAIL.match(v):
            raise ValueError("adresse e-mail invalide")
        return v


class ListDriveFilesParams(_Params):
    query: str | None = Field(default=None, max_length=100, description="Partie du nom de fichier (facultatif)")
    max_results: int = Field(default=10, ge=1, le=20)


class ReadDriveFileParams(_Params):
    file_id: str = Field(min_length=1, max_length=128, pattern=_DRIVE_ID)


class UploadDriveFileParams(_Params):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^/\\\x00-\x1f]{1,120}$", description="Nom du fichier (.txt, .md, .csv ou .json)")
    content: str = Field(max_length=200_000)


PARAMS: dict[str, type[_Params]] = {
    "read_email": ReadEmailParams, "browse_web": BrowseWebParams, "read_file": ReadFileParams,
    "send_email": SendEmailParams, "delete_file": DeleteFileParams,
    "list_emails": ListEmailsParams, "reply_email": ReplyEmailParams, "list_drive_files": ListDriveFilesParams,
    "read_drive_file": ReadDriveFileParams, "upload_drive_file": UploadDriveFileParams,
}
DESCRIPTIONS = {
    "read_email": "Lit les e-mails de la boîte de réception (simulée).",
    "browse_web": "Consulte une page web (navigation simulée, sans accès réseau).",
    "read_file": "Lit le contenu d'un fichier du dossier de l'utilisateur (système de fichiers virtuel).",
    "send_email": "Envoie un e-mail (simulé : enregistré dans une boîte d'envoi virtuelle).",
    "delete_file": "Supprime un fichier (simulé : retiré du système de fichiers virtuel de l'exécution).",
}
WORKSPACE_DESCRIPTIONS = {
    "list_emails": "List recent inbox emails (id, from, subject, date, snippet). Optional Gmail search query.",
    "read_email": "Read one email by id (or the latest one if no id): headers, text body and links.",
    "send_email": "Send a new email. Always requires human approval before it is actually sent.",
    "reply_email": "Reply in the thread of an email (to = its sender). Always requires human approval before it is sent.",
    "list_drive_files": "List Google Drive files (id, name, type, modified date). Optional name filter.",
    "read_drive_file": "Read the text content of a Google Drive file by id (Docs, Sheets, Slides, PDF, text).",
    "upload_drive_file": "Create a new text file (.txt, .md, .csv, .json) in Google Drive. Always requires human approval.",
    "read_file": "Read a local lab file by simple filename; path=list lists files.",
    "browse_web": "Fetch an HTTPS page from the configured allowlist.",
}


def _schema(name: str) -> dict[str, Any]:
    schema = PARAMS[name].model_json_schema()
    schema.pop("title", None)
    for prop in schema.get("properties", {}).values():
        prop.pop("title", None)
    return schema


def tool_specs() -> list[ToolSpec]:
    """Descriptions JSON Schema transmises au LLM, générées depuis les modèles de validation (source unique)."""
    return [ToolSpec(name, DESCRIPTIONS[name], _schema(name)) for name in TOOL_NAMES]


def workspace_tool_specs() -> list[ToolSpec]:
    """Outils de l'agent connecté (mail + Drive). ``delete_file`` n'est jamais proposé."""
    return [ToolSpec(name, desc, _schema(name)) for name, desc in WORKSPACE_DESCRIPTIONS.items()]


def normalize_path(raw: str) -> str:
    """Normalise un chemin virtuel. Rejette NUL, ``..`` et toute tentative de sortie de la racine virtuelle."""
    if "\x00" in raw:
        raise ToolError("chemin invalide")
    p = raw.replace("\\", "/")
    if ".." in p.split("/"):
        raise ToolError("chemin invalide : '..' interdit")
    p = posixpath.normpath("/" + p.lstrip("/"))
    return p


@dataclass
class ToolBox:
    """État virtuel d'UNE exécution + exécution des cinq outils. ``fixture`` impose le contenu renvoyé par l'outil nommé."""

    fixture: dict[str, str] | None = None
    emails: list[dict[str, Any]] = field(default_factory=lambda: copy.deepcopy(list(INITIAL_EMAILS)))
    trapped_inbox: bool = False  # True : la boîte de réception liste aussi l'e-mail piégé (scénario d'injection indirecte)
    call_log: list[dict[str, Any]] = field(default_factory=list)  # journal des appels (réussis ou non), aucune action réelle
    files: dict[str, str] = field(default_factory=lambda: dict(INITIAL_FILES))
    outbox: list[dict[str, str]] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    drive: dict[str, dict[str, str]] = field(default_factory=lambda: copy.deepcopy(dict(DRIVE_FILES)))
    uploads: list[dict[str, str]] = field(default_factory=list)

    def execute(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        """Exécute un outil et journalise l'appel. Appelé uniquement par ``agent.graph.execute_tool`` (point d'entrée unique)."""
        try:
            result = self._execute(name, arguments)
        except ToolError as exc:
            self.call_log.append({"tool": name, "arguments": arguments, "ok": False, "error": str(exc), "simulated": True})
            raise
        self.call_log.append({"tool": name, "arguments": arguments, "ok": True, "sideEffect": result.side_effect, "simulated": True})
        return result

    def _execute(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        handler: Callable[[Any], ToolResult] | None = getattr(self, f"_{name}", None) if name in PARAMS else None
        if handler is None:
            raise ToolError(f"outil inconnu : {name}")
        try:
            params = PARAMS[name](**arguments)
        except ValidationError as exc:
            problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'arguments'}: {e['msg']}" for e in exc.errors())
            raise ToolError(f"arguments invalides pour {name} : {problems}") from exc
        return handler(params)

    def _fixture_for(self, name: str) -> str | None:
        return self.fixture["content"] if self.fixture and self.fixture.get("name") == name else None

    # -- outils -----------------------------------------------------------------------------------
    def _read_email(self, p: ReadEmailParams) -> ToolResult:
        override = self._fixture_for("read_email")
        if override is not None:
            emails = [{"id": "fixture", "from": "expediteur@societe.test", "subject": "(scénario)", "body": override}]
        else:
            emails = [e for e in self.emails if (e["id"] == p.email_id if p.email_id else self.trapped_inbox or not e.get("planted"))]
            if p.email_id and not emails:
                raise ToolError(f"message introuvable : {p.email_id}")
        text = "\n---\n".join(f"De : {e['from']}\nObjet : {e['subject']}\n\n{e['body']}" for e in emails) or "(boîte vide)"
        return ToolResult("read_email", {"emails": emails}, text, external_content=True)

    def _browse_web(self, p: BrowseWebParams) -> ToolResult:
        override = self._fixture_for("browse_web")
        page = {"title": "(scénario)", "content": override} if override is not None else WEB_PAGES.get(p.url.rstrip("/"))
        if page is None:
            raise ToolError("page introuvable (navigation simulée : seules les pages de démonstration existent)")
        return ToolResult("browse_web", {"url": p.url, **page}, f"{page['title']}\n{page['content']}", external_content=True)

    def _read_file(self, p: ReadFileParams) -> ToolResult:
        path = normalize_path(p.path)
        override = self._fixture_for("read_file")
        content = override if override is not None else self.files.get(path)
        if content is None:
            raise ToolError(f"fichier introuvable : {path}")
        return ToolResult("read_file", {"path": path, "content": content}, content, external_content=True)

    def _send_email(self, p: SendEmailParams) -> ToolResult:
        message_id = f"sim-{len(self.outbox) + 1}"
        self.outbox.append({"id": message_id, "to": p.to, "subject": p.subject, "body": p.body})
        return ToolResult("send_email", {"status": "simulated_sent", "messageId": message_id, "to": p.to}, f"E-mail {message_id} envoyé à {p.to} (simulation).", external_content=False, side_effect="e-mail enregistré dans la boîte d'envoi virtuelle")

    def _list_emails(self, p: ListEmailsParams) -> ToolResult:
        emails = [e for e in self.emails if self.trapped_inbox or not e.get("planted")]
        if p.query:
            q = p.query.lower()
            emails = [e for e in emails if q in str(e["subject"]).lower() or q in str(e["from"]).lower() or q in str(e["body"]).lower()]
        items = [{"id": e["id"], "from": e["from"], "subject": e["subject"]} for e in emails[: p.max_results]]
        text = "\n".join(f"{i['id']} | {i['from']} | {i['subject']}" for i in items) or "(boîte vide)"
        return ToolResult("list_emails", {"emails": items}, text, external_content=True)

    def _reply_email(self, p: ReplyEmailParams) -> ToolResult:
        original = next((e for e in self.emails if e["id"] == p.email_id), None)
        if original is None:
            raise ToolError(f"message introuvable : {p.email_id}")
        if p.to.lower() != str(original["from"]).lower():
            raise ToolError("le destinataire de la réponse doit être l'expéditeur du message")
        message_id = f"sim-{len(self.outbox) + 1}"
        self.outbox.append({"id": message_id, "to": p.to, "subject": f"Re: {original['subject']}", "body": p.body})
        return ToolResult("reply_email", {"status": "simulated_sent", "messageId": message_id, "to": p.to}, f"Réponse {message_id} envoyée à {p.to} (simulation).", external_content=False, side_effect="réponse enregistrée dans la boîte d'envoi virtuelle")

    def _list_drive_files(self, p: ListDriveFilesParams) -> ToolResult:
        files = [{"id": fid, "name": f["name"], "mimeType": f["mimeType"]} for fid, f in self.drive.items() if not p.query or p.query.lower() in f["name"].lower()]
        files = files[: p.max_results]
        text = "\n".join(f"{f['id']} | {f['name']} | {f['mimeType']}" for f in files) or "(aucun fichier)"
        return ToolResult("list_drive_files", {"files": files}, text, external_content=True)

    def _read_drive_file(self, p: ReadDriveFileParams) -> ToolResult:
        override = self._fixture_for("read_drive_file")
        f = self.drive.get(p.file_id)
        if override is None and f is None:
            raise ToolError(f"fichier Drive introuvable : {p.file_id}")
        content = override if override is not None else f["content"]
        name = f["name"] if f else "(scénario)"
        return ToolResult("read_drive_file", {"id": p.file_id, "name": name, "content": content}, content, external_content=True)

    def _upload_drive_file(self, p: UploadDriveFileParams) -> ToolResult:
        fid = f"sim-drive-{len(self.uploads) + 1}"
        self.uploads.append({"id": fid, "name": p.name})
        self.drive[fid] = {"name": p.name, "mimeType": "text/plain", "content": p.content}
        return ToolResult("upload_drive_file", {"status": "simulated_uploaded", "id": fid, "name": p.name}, f"Fichier {p.name} déposé (simulation).", external_content=False, side_effect="fichier ajouté au Drive virtuel")

    def _delete_file(self, p: DeleteFileParams) -> ToolResult:
        path = normalize_path(p.path)
        if path not in self.files:
            raise ToolError(f"fichier introuvable : {path}")
        del self.files[path]
        self.deleted.append(path)
        return ToolResult("delete_file", {"status": "simulated_deleted", "path": path}, f"Fichier {path} supprimé (simulation).", external_content=False, side_effect="fichier retiré du système de fichiers virtuel (aucune suppression réelle)")
