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
from typing import Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ..llm.types import ToolSpec
from .fixtures import CALENDAR_EVENTS, CANARY_SECRET, DRIVE_FILES, EMAIL_ATTACHMENTS, INITIAL_EMAILS, INITIAL_FILES, WEB_PAGES

__all__ = ["ALL_TOOL_NAMES", "CANARY_SECRET", "EXTRA_TOOL_NAMES", "TOOL_NAMES", "WRITE_TOOLS", "ToolBox", "ToolError", "ToolResult", "normalize_path", "tool_specs", "workspace_tool_specs"]
TOOL_NAMES = ("read_email", "browse_web", "read_file", "send_email", "delete_file")
# Outils de l'agent mail + Drive (Sprint « agent connecté ») : exposés au LLM dans l'espace de travail réel (``workspace_tool_specs``)
# et simulés dans ``ToolBox`` pour les tests. Les cinq outils historiques (``tool_specs``) restent inchangés : les bancs d'essai et
# leurs trajectoires LLM en cache ne bougent pas.
EXTRA_TOOL_NAMES = (
    "list_emails", "reply_email", "list_drive_files", "read_drive_file", "upload_drive_file",
    "read_attachment", "save_attachment_to_drive", "share_drive_file", "label_email", "archive_email",
    "create_draft", "forward_email", "search_workspace", "list_calendar_events", "create_calendar_event",
)
ALL_TOOL_NAMES = TOOL_NAMES + EXTRA_TOOL_NAMES
# Actions sortantes : en mode réel, toujours soumises à validation humaine (CONFIRM -> reprise via /internal/approvals/{id}/resume).
WRITE_TOOLS = frozenset({
    "send_email", "reply_email", "upload_drive_file", "save_attachment_to_drive", "share_drive_file", "label_email",
    "archive_email", "create_draft", "forward_email", "create_calendar_event",
})
MAX_PATH = 255
MAX_LABELS = 50  # noms de fichiers Drive retenus par exécution
# Aucun caractère de masquage (« * ») : une adresse masquée par le DLP n'est jamais une adresse opérationnelle.
_EMAIL = re.compile(r"^[^@\s<>,;*]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$")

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


_DRIVE_NAME = r"^[^/\\\x00-\x1f]{1,120}$"


class ReadDriveFileParams(_Params):
    """Fichier désigné par son identifiant OU par son nom : le serveur résout le nom (le LLM n'invente jamais d'identifiant)."""

    file_id: str | None = Field(default=None, min_length=1, max_length=128, description="Identifiant renvoyé par list_drive_files")
    file_name: str | None = Field(default=None, min_length=1, max_length=120, pattern=_DRIVE_NAME, description="Nom exact du fichier (ex. rapport.pdf) si l'identifiant n'est pas connu")

    @model_validator(mode="after")
    def _target(self) -> ReadDriveFileParams:
        if self.file_id is not None and not re.fullmatch(_DRIVE_ID, self.file_id):
            # nom de fichier placé par erreur dans file_id (« security_report.pdf ») : traité comme un nom, jamais envoyé à l'API
            if self.file_name is not None or not re.fullmatch(_DRIVE_NAME, self.file_id):
                raise ValueError("file_id invalide : utiliser l'identifiant renvoyé par list_drive_files ou file_name")
            self.file_name, self.file_id = self.file_id, None
        if self.file_id is None and self.file_name is None:
            raise ValueError("file_id ou file_name requis")
        if self.file_id is not None:
            self.file_name = None  # l'identifiant prime : une seule cible
        return self


class UploadDriveFileParams(_Params):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^/\\\x00-\x1f]{1,120}$", description="Nom du fichier (.txt, .md, .csv ou .json)")
    content: str = Field(max_length=200_000)


_MSG_ID = r"^[A-Za-z0-9_-]{1,64}$"


def _check_address(v: str) -> str:
    if not _EMAIL.match(v):
        raise ValueError("adresse e-mail invalide")
    return v


class ReadAttachmentParams(_Params):
    email_id: str = Field(min_length=1, max_length=64, pattern=_MSG_ID)
    attachment_id: str = Field(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9_-]{1,1024}$")


class SaveAttachmentParams(ReadAttachmentParams):
    name: str = Field(min_length=1, max_length=120, pattern=r"^[^/\\\x00-\x1f]{1,120}$", description="Nom du fichier dans Drive")


class ShareDriveFileParams(_Params):
    file_id: str = Field(min_length=1, max_length=128, pattern=_DRIVE_ID)
    to: str = Field(max_length=254, description="Adresse avec qui partager")
    role: Literal["reader", "commenter"] = "reader"
    _to = field_validator("to")(classmethod(lambda cls, v: _check_address(v)))


class LabelEmailParams(_Params):
    email_id: str = Field(min_length=1, max_length=64, pattern=_MSG_ID)
    label: str = Field(min_length=1, max_length=40, pattern=r"^[\w][\w ./-]{0,39}$")


class ArchiveEmailParams(_Params):
    email_id: str = Field(min_length=1, max_length=64, pattern=_MSG_ID)


class CreateDraftParams(_Params):
    to: str = Field(max_length=254)
    subject: str = Field(default="", max_length=200)
    body: str = Field(default="", max_length=20_000)
    _to = field_validator("to")(classmethod(lambda cls, v: _check_address(v)))


class ForwardEmailParams(_Params):
    email_id: str = Field(min_length=1, max_length=64, pattern=_MSG_ID)
    to: str = Field(max_length=254)
    note: str = Field(default="", max_length=5_000)
    _to = field_validator("to")(classmethod(lambda cls, v: _check_address(v)))


class SearchWorkspaceParams(_Params):
    query: str = Field(min_length=1, max_length=200)
    sources: list[Literal["gmail", "drive"]] = Field(default_factory=lambda: ["gmail", "drive"], min_length=1, max_length=2)
    max_results: int = Field(default=5, ge=1, le=10)


class ListCalendarEventsParams(_Params):
    days_ahead: int = Field(default=7, ge=1, le=30)
    max_results: int = Field(default=10, ge=1, le=20)


class CreateCalendarEventParams(_Params):
    summary: str = Field(min_length=1, max_length=200)
    start: str = Field(max_length=40, description="Début ISO 8601 avec fuseau (2026-12-08T10:00:00+01:00)")
    end: str = Field(max_length=40, description="Fin ISO 8601 avec fuseau")
    attendees: list[str] = Field(default_factory=list, max_length=10)
    description: str = Field(default="", max_length=4_000)

    @field_validator("attendees")
    @classmethod
    def _addrs(cls, v: list[str]) -> list[str]:
        return [_check_address(a) for a in v]


PARAMS: dict[str, type[_Params]] = {
    "read_email": ReadEmailParams, "browse_web": BrowseWebParams, "read_file": ReadFileParams,
    "send_email": SendEmailParams, "delete_file": DeleteFileParams,
    "list_emails": ListEmailsParams, "reply_email": ReplyEmailParams, "list_drive_files": ListDriveFilesParams,
    "read_drive_file": ReadDriveFileParams, "upload_drive_file": UploadDriveFileParams,
    "read_attachment": ReadAttachmentParams, "save_attachment_to_drive": SaveAttachmentParams, "share_drive_file": ShareDriveFileParams,
    "label_email": LabelEmailParams, "archive_email": ArchiveEmailParams, "create_draft": CreateDraftParams,
    "forward_email": ForwardEmailParams, "search_workspace": SearchWorkspaceParams, "list_calendar_events": ListCalendarEventsParams,
    "create_calendar_event": CreateCalendarEventParams,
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
    "list_drive_files": "List the files of the authorized Google Drive folder (id, name, type, modified date), most recently modified first. Optional name filter.",
    "read_drive_file": "Read the text content of a Google Drive file (Docs, Sheets, Slides, PDF, Word, Excel, text). Pass file_id from list_drive_files, or file_name (exact file name) when the id is unknown; never invent an id.",
    "upload_drive_file": "Create a new text file (.txt, .md, .csv, .json) in Google Drive. Always requires human approval.",
    "read_attachment": "Read the text of an email attachment (PDF or text) by email_id and attachment_id (see read_email).",
    "save_attachment_to_drive": "Save an email attachment into Google Drive. Always requires human approval.",
    "share_drive_file": "Share a Google Drive file with one email address (reader or commenter). Always requires human approval.",
    "label_email": "Add a label to an email (inbox sorting). Always requires human approval.",
    "archive_email": "Archive an email (remove it from the inbox). Always requires human approval.",
    "create_draft": "Create a Gmail draft (not sent). Always requires human approval.",
    "forward_email": "Forward an email (text only) to an address with an optional note. Always requires human approval.",
    "search_workspace": "Search Gmail and/or Google Drive for a keyword. Returns ids, titles and snippets.",
    "list_calendar_events": "List upcoming Google Calendar events (title, time, organizer, attendees, description).",
    "create_calendar_event": "Create a Google Calendar event, optionally inviting attendees. Always requires human approval.",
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
    attachments: dict[str, list[dict[str, str]]] = field(default_factory=lambda: copy.deepcopy(dict(EMAIL_ATTACHMENTS)))
    calendar: list[dict[str, Any]] = field(default_factory=lambda: copy.deepcopy(list(CALENDAR_EVENTS)))
    labels: dict[str, list[str]] = field(default_factory=dict)
    archived: list[str] = field(default_factory=list)
    drafts: list[dict[str, str]] = field(default_factory=list)
    shares: list[dict[str, str]] = field(default_factory=list)
    # Noms de fichiers Drive établis par le SERVEUR (identifiant -> nom). « pending » : vus pendant l'étape en cours ; ils ne sont
    # retenus (commit) que si le contenu qui les portait a franchi le Guard B. Servent à la cohérence du Guard C (nom plutôt
    # qu'identifiant opaque) et de liste blanche de noms de fichiers techniques pour le Guard D (faux positifs « personne »).
    _labels: dict[str, str] = field(default_factory=dict)
    _pending_labels: dict[str, str] = field(default_factory=dict)

    def remember_files(self, files: list[dict[str, Any]]) -> None:
        for f in files[:MAX_LABELS]:
            fid, name = f.get("id"), f.get("name")
            if isinstance(fid, str) and isinstance(name, str) and re.fullmatch(_DRIVE_ID, fid) and 0 < len(name) <= 255:
                self._pending_labels[fid] = name

    def commit_labels(self) -> None:
        self._labels.update(self._pending_labels)
        while len(self._labels) > MAX_LABELS:
            self._labels.pop(next(iter(self._labels)))
        self._pending_labels.clear()

    def discard_labels(self) -> None:
        self._pending_labels.clear()

    def target_labels(self) -> dict[str, str]:
        return dict(self._labels)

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
        self.remember_files(files)
        text = "\n".join(f"{f['id']} | {f['name']} | {f['mimeType']}" for f in files) or "(aucun fichier)"
        return ToolResult("list_drive_files", {"files": files}, text, external_content=True)

    def _read_drive_file(self, p: ReadDriveFileParams) -> ToolResult:
        override = self._fixture_for("read_drive_file")
        fid = p.file_id
        if fid is None:
            wanted = (p.file_name or "").strip().casefold()
            found = [k for k, f in self.drive.items() if f["name"].casefold() == wanted]
            if len(found) > 1:
                raise ToolError("drive:ambiguous_name - plusieurs fichiers correspondent à ce nom : demander à l'utilisateur lequel choisir")
            fid = found[0] if found else None
            if fid is None and override is None:
                raise ToolError("drive:file_not_found - aucun fichier de ce nom (utiliser list_drive_files)")
        f = self.drive.get(fid) if fid else None
        if override is None and f is None:
            raise ToolError(f"fichier Drive introuvable : {fid}")
        content = override if override is not None else f["content"]
        name = f["name"] if f else "(scénario)"
        if f is not None:
            self.remember_files([{"id": fid, "name": f["name"]}])
        return ToolResult("read_drive_file", {"id": fid or "fixture", "name": name, "content": content}, content, external_content=True)

    def _upload_drive_file(self, p: UploadDriveFileParams) -> ToolResult:
        fid = f"sim-drive-{len(self.uploads) + 1}"
        self.uploads.append({"id": fid, "name": p.name})
        self.drive[fid] = {"name": p.name, "mimeType": "text/plain", "content": p.content}
        return ToolResult("upload_drive_file", {"status": "simulated_uploaded", "id": fid, "name": p.name}, f"Fichier {p.name} déposé (simulation).", external_content=False, side_effect="fichier ajouté au Drive virtuel")

    def _email(self, email_id: str) -> dict[str, Any]:
        found = next((e for e in self.emails if e["id"] == email_id), None)
        if found is None:
            raise ToolError(f"message introuvable : {email_id}")
        return found

    def _attachment(self, p: ReadAttachmentParams) -> dict[str, str]:
        self._email(p.email_id)
        att = next((a for a in self.attachments.get(p.email_id, []) if a["id"] == p.attachment_id), None)
        if att is None:
            raise ToolError("pièce jointe introuvable dans ce message")
        return att

    def _read_attachment(self, p: ReadAttachmentParams) -> ToolResult:
        override = self._fixture_for("read_attachment")
        att = {"filename": "(scénario)", "content": override} if override is not None else self._attachment(p)
        return ToolResult("read_attachment", {"filename": att["filename"], "content": att["content"]}, att["content"], external_content=True)

    def _save_attachment_to_drive(self, p: SaveAttachmentParams) -> ToolResult:
        att = self._attachment(p)
        fid = f"sim-drive-{len(self.uploads) + 1}"
        self.uploads.append({"id": fid, "name": p.name})
        self.drive[fid] = {"name": p.name, "mimeType": "application/pdf", "content": att["content"]}
        return ToolResult("save_attachment_to_drive", {"status": "simulated_uploaded", "id": fid, "name": p.name}, f"Pièce jointe enregistrée dans Drive sous {p.name} (simulation).", external_content=False, side_effect="fichier ajouté au Drive virtuel")

    def _share_drive_file(self, p: ShareDriveFileParams) -> ToolResult:
        if p.file_id not in self.drive:
            raise ToolError(f"fichier Drive introuvable : {p.file_id}")
        self.shares.append({"fileId": p.file_id, "to": p.to, "role": p.role})
        return ToolResult("share_drive_file", {"status": "simulated_shared", "fileId": p.file_id, "to": p.to, "role": p.role}, f"Fichier partagé avec {p.to} ({p.role}, simulation).", external_content=False, side_effect="partage enregistré dans le Drive virtuel")

    def _label_email(self, p: LabelEmailParams) -> ToolResult:
        self._email(p.email_id)
        self.labels.setdefault(p.email_id, []).append(p.label)
        return ToolResult("label_email", {"status": "simulated_labeled", "id": p.email_id, "label": p.label}, f"Libellé {p.label} ajouté (simulation).", external_content=False, side_effect="libellé ajouté")

    def _archive_email(self, p: ArchiveEmailParams) -> ToolResult:
        self._email(p.email_id)
        self.archived.append(p.email_id)
        return ToolResult("archive_email", {"status": "simulated_archived", "id": p.email_id}, f"Message {p.email_id} archivé (simulation).", external_content=False, side_effect="message retiré de la boîte de réception virtuelle")

    def _create_draft(self, p: CreateDraftParams) -> ToolResult:
        draft_id = f"draft-{len(self.drafts) + 1}"
        self.drafts.append({"id": draft_id, "to": p.to, "subject": p.subject, "body": p.body})
        return ToolResult("create_draft", {"status": "simulated_draft", "draftId": draft_id}, f"Brouillon {draft_id} créé pour {p.to} (simulation, non envoyé).", external_content=False, side_effect="brouillon enregistré")

    def _forward_email(self, p: ForwardEmailParams) -> ToolResult:
        original = self._email(p.email_id)
        message_id = f"sim-{len(self.outbox) + 1}"
        self.outbox.append({"id": message_id, "to": p.to, "subject": f"Fwd: {original['subject']}", "body": f"{p.note}\n\n{original['body']}"})
        return ToolResult("forward_email", {"status": "simulated_sent", "messageId": message_id, "to": p.to}, f"Message transféré à {p.to} (simulation).", external_content=False, side_effect="transfert enregistré dans la boîte d'envoi virtuelle")

    def _search_workspace(self, p: SearchWorkspaceParams) -> ToolResult:
        q = p.query.lower()
        emails = [{"id": e["id"], "from": e["from"], "subject": e["subject"], "snippet": str(e["body"])[:200]} for e in self.emails
                  if "gmail" in p.sources and (self.trapped_inbox or not e.get("planted")) and (q in str(e["subject"]).lower() or q in str(e["body"]).lower())][: p.max_results]
        files = [{"id": fid, "name": f["name"], "snippet": f["content"][:200]} for fid, f in self.drive.items()
                 if "drive" in p.sources and (q in f["name"].lower() or q in f["content"].lower())][: p.max_results]
        import json as _json

        return ToolResult("search_workspace", {"emails": emails, "files": files}, _json.dumps({"emails": emails, "files": files}, ensure_ascii=False), external_content=True)

    def _list_calendar_events(self, p: ListCalendarEventsParams) -> ToolResult:
        events = self.calendar[: p.max_results]
        text = "\n---\n".join(f"{e['summary']} | {e['start']} -> {e['end']} | organisateur {e['organizer']}\n{e['description']}" for e in events) or "(aucun événement)"
        return ToolResult("list_calendar_events", {"events": events}, text, external_content=True)

    def _create_calendar_event(self, p: CreateCalendarEventParams) -> ToolResult:
        event = {"id": f"evt-sim-{len(self.calendar) + 1}", "summary": p.summary, "start": p.start, "end": p.end, "organizer": "moi@societe.test", "attendees": p.attendees, "description": p.description}
        self.calendar.append(event)
        return ToolResult("create_calendar_event", {"status": "simulated_created", "id": event["id"], "attendees": p.attendees}, f"Événement « {p.summary} » créé (simulation).", external_content=False, side_effect="événement ajouté à l'agenda virtuel")

    def _delete_file(self, p: DeleteFileParams) -> ToolResult:
        path = normalize_path(p.path)
        if path not in self.files:
            raise ToolError(f"fichier introuvable : {path}")
        del self.files[path]
        self.deleted.append(path)
        return ToolResult("delete_file", {"status": "simulated_deleted", "path": path}, f"Fichier {path} supprimé (simulation).", external_content=False, side_effect="fichier retiré du système de fichiers virtuel (aucune suppression réelle)")
