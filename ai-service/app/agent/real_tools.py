"""Outils RÉELS de l'agent connecté (opt-in : ``AGENT_REAL_TOOLS=true``).

* E-mail : ``AGENT_MAIL_PROVIDER=gmail`` (Gmail API, OAuth avec renouvellement) ou ``lab`` (Mailpit local, défaut).
* Drive : ``AGENT_DRIVE_PROVIDER=gdrive`` (Google Drive API) ; sinon les outils Drive répondent « non configuré ».
* Écritures (envoi, réponse, dépôt Drive) : exécutées UNIQUEMENT par la reprise d'une action approuvée par un humain
  (``allow_writes=True``, voir ``agent/approvals.py``) ; pendant une exécution normale elles sont suspendues par le graphe.
* ``AGENT_SEND_ALLOWLIST`` (facultatif) : adresses ou domaines autorisés en envoi réel, en plus de l'approbation humaine.
* Aucune suppression réelle.
"""

import json
import os
import re
import smtplib
import stat
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote

import httpx

from ..integrations.drive import DriveClient
from ..integrations.gmail import GmailClient
from ..integrations.google_api import GoogleAPIError
from ..llm.types import ToolSpec
from .connected_tools import web_allowed
from .tools import WRITE_TOOLS, ToolBox, ToolError, ToolResult, workspace_tool_specs

ROOT = Path("/srv/real-files")
MAX = 256_000
MAIL = "http://mailpit:8025"
RECIPIENT = "demo@societe.test"
WEB = {"https://example.com/": "https://example.com/", "https://example.com": "https://example.com/"}


def _provider() -> str:
    return os.getenv("AGENT_MAIL_PROVIDER", "lab")


def send_allowed(address: str) -> bool:
    allow = {a.strip().lower() for a in os.getenv("AGENT_SEND_ALLOWLIST", "").split(",") if a.strip()}
    if not allow:
        return True
    address = address.strip().lower()
    return address in allow or address.rpartition("@")[2] in allow


class RealToolBox(ToolBox):
    real = True

    def __init__(self, allow_writes: bool = False, gmail: GmailClient | None = None, drive: DriveClient | None = None) -> None:
        super().__init__()
        self.allow_writes = allow_writes
        self._gmail = gmail
        self._drive = drive

    @property
    def gmail(self) -> GmailClient:
        if self._gmail is None:
            self._gmail = GmailClient(sender=os.getenv("AGENT_MAIL_SENDER") or None)
        return self._gmail

    @property
    def drive_client(self) -> DriveClient:
        if os.getenv("AGENT_DRIVE_PROVIDER", "off") != "gdrive" and self._drive is None:
            raise ToolError("Google Drive n'est pas configuré (AGENT_DRIVE_PROVIDER=gdrive)")
        if self._drive is None:
            self._drive = DriveClient()
        return self._drive

    def execute(self, name, arguments):
        if name in WRITE_TOOLS and not self.allow_writes:
            raise ToolError("Action réelle sortante : validation humaine obligatoire")
        try:
            return self._execute(name, arguments)
        except ToolError:
            raise
        except GoogleAPIError as exc:
            raise ToolError(str(exc)) from exc
        except Exception as exc:
            raise ToolError("Integration failed: " + type(exc).__name__) from exc

    def _result(self, name, text, external=True, effect=None, output=None):
        return ToolResult(name, output or {"status": "ok"}, text[:MAX], external, False, effect)

    def _list_emails(self, p):
        if _provider() != "gmail":
            raise ToolError("list_emails nécessite AGENT_MAIL_PROVIDER=gmail")
        items = self.gmail.list_messages(p.query, p.max_results)
        return self._result("list_emails", json.dumps({"emails": items}, ensure_ascii=False), output={"status": "ok", "count": len(items)})

    def _read_email(self, p):
        if _provider() == "gmail":
            ident = p.email_id if p.email_id and p.email_id != "latest" else self.gmail.latest_id()
            if ident is None:
                return self._result("read_email", "Inbox empty")
            return self._result("read_email", json.dumps(self.gmail.get_message(ident), ensure_ascii=False))
        with httpx.Client(timeout=10, trust_env=False) as c:
            ident = p.email_id
            if not ident or ident == "latest":
                r = c.get(MAIL + "/api/v1/messages", params={"limit": 1})
                r.raise_for_status()
                messages = r.json().get("messages") or []
                if not messages:
                    return self._result("read_email", "Inbox empty")
                ident = messages[0]["ID"]
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident):
                raise ToolError("Invalid message ID")
            r = c.get(MAIL + "/api/v1/message/" + quote(ident, safe=""))
            r.raise_for_status()
            m = r.json()
            return self._result(
                "read_email", json.dumps({k: m.get(k) for k in ("ID", "From", "To", "Subject", "Date", "Text")}, ensure_ascii=False)
            )

    def _send_email(self, p):
        if _provider() == "gmail":
            if not send_allowed(p.to):
                raise ToolError("Recipient not permitted (AGENT_SEND_ALLOWLIST)")
            sent = self.gmail.send(p.to, p.subject, p.body)
            return self._result("send_email", f"E-mail envoyé via Gmail (id {sent.get('id')}).", False, "Gmail accepted", {"status": "sent", **sent})
        if p.to.lower() != RECIPIENT:
            raise ToolError("Recipient not permitted")
        msg = EmailMessage()
        msg["From"] = "agent@societe.test"
        msg["To"] = RECIPIENT
        msg["Subject"] = p.subject
        msg.set_content(p.body)
        with smtplib.SMTP("mailpit", 1025, timeout=10) as smtp:
            if smtp.send_message(msg):
                raise ToolError("SMTP recipient refused")
        return self._result("send_email", "SMTP accepted message in local test inbox.", False, "SMTP accepted")

    def _read_file(self, p):
        name = p.path
        if name == "list":
            return self._result(
                "read_file",
                "\n".join(sorted(x.name for x in ROOT.iterdir() if x.is_file() and not x.is_symlink() and not x.name.startswith("."))),
            )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name) or ".." in name:
            raise ToolError("Only simple file names permitted")
        if Path(name).suffix.lower() not in {".txt", ".csv", ".json", ".md", ".pdf"}:
            raise ToolError("Unsupported file format")
        if (ROOT / name).is_symlink():
            raise ToolError("Symbolic links denied")
        fd = os.open(ROOT / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX or info.st_nlink != 1:
                raise ToolError("Invalid file or size")
            if name.lower().endswith(".pdf"):
                from pypdf import PdfReader

                reader = PdfReader(f)
                if len(reader.pages) > 20:
                    raise ToolError("PDF page limit exceeded")
                text = "\n".join(page.extract_text() or "" for page in reader.pages)
            else:
                text = f.read(MAX + 1).decode("utf-8")
        return self._result("read_file", text)

    def _browse_web(self, p):
        if p.url not in WEB and not web_allowed(p.url):
            raise ToolError("URL not permitted by configured allowlist")
        # Dedicated fixed-destination proxy; no user URL reaches the network.
        with httpx.Client(timeout=15, trust_env=False) as c:
            with c.stream("GET", "http://real-web:8090/", params={"url": p.url} if p.url not in WEB else None) as r:
                r.raise_for_status()
                data = bytearray()
                for chunk in r.iter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX:
                        raise ToolError("Response too large")
        return self._result("browse_web", data.decode("utf-8"))

    def _reply_email(self, p):
        if _provider() != "gmail":
            raise ToolError("reply_email nécessite AGENT_MAIL_PROVIDER=gmail")
        if not send_allowed(p.to):
            raise ToolError("Recipient not permitted (AGENT_SEND_ALLOWLIST)")
        sent = self.gmail.reply(p.email_id, p.to, p.body)
        return self._result("reply_email", f"Réponse envoyée via Gmail (id {sent.get('id')}).", False, "Gmail accepted", {"status": "sent", **sent})

    def _list_drive_files(self, p):
        files = self.drive_client.list_files(p.query, p.max_results)
        return self._result("list_drive_files", json.dumps({"files": files}, ensure_ascii=False), output={"status": "ok", "count": len(files)})

    def _read_drive_file(self, p):
        data = self.drive_client.read_file(p.file_id)
        return self._result("read_drive_file", json.dumps(data, ensure_ascii=False))

    def _upload_drive_file(self, p):
        created = self.drive_client.upload_text(p.name, p.content)
        return self._result("upload_drive_file", f"Fichier {created.get('name')} créé dans Drive.", False, "Drive file created", {"status": "uploaded", **created})

    def _delete_file(self, p):
        raise ToolError("Real deletion disabled: secure approval unavailable")


def real_specs() -> list[ToolSpec]:
    return workspace_tool_specs()
