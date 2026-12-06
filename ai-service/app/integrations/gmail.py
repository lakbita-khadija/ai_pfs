"""Connecteur Gmail de l'agent réel : lister, lire (corps texte, liens, en-têtes d'authentification), envoyer, répondre.

Scopes requis : ``gmail.readonly`` (lecture) et ``gmail.send`` (envoi). Le contenu lu est une donnée NON FIABLE : il est
renvoyé à l'agent qui le fait passer par le Guard B et le détecteur de phishing avant le LLM. Aucune pièce jointe n'est lue.
"""
from __future__ import annotations

import base64
import re
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Any

import httpx

from .google_api import GoogleAPI, GoogleAPIError
from .google_auth import GoogleCredentials

GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1/users/me/"
MESSAGE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ATTACHMENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,1024}$")
LABEL_NAME = re.compile(r"^[\w][\w ./-]{0,39}$")
MAX_ATTACHMENT_BYTES = 5_000_000
MAX_BODY_CHARS = 20_000
MAX_LINKS = 50
MAX_LIST = 10
KEPT_HEADERS = ("From", "To", "Cc", "Subject", "Date", "Reply-To", "Message-ID", "References", "Authentication-Results")


class _HTMLText(HTMLParser):
    """HTML -> texte + liens (texte affiché, adresse réelle). Scripts et styles ignorés."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[dict[str, str]] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "head"}:
            self._skip += 1
        elif tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._anchor = []
        elif tag in {"br", "p", "div", "li", "tr", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "head"} and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            if len(self.links) < MAX_LINKS and self._href:
                self.links.append({"text": " ".join("".join(self._anchor).split())[:200], "href": self._href[:2048]})
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.parts.append(data)
        if self._href is not None:
            self._anchor.append(data)

    def handle_comment(self, data: str) -> None:
        # Les commentaires HTML sont un vecteur classique d'injection indirecte : on les garde visibles pour le Guard B.
        self.parts.append(f" <!--{data}--> ")


def html_to_text(html: str) -> tuple[str, list[dict[str, str]]]:
    parser = _HTMLText()
    parser.feed(html)
    parser.close()
    text = re.sub(r"[ \t]+", " ", "".join(parser.parts))
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text, parser.links


_URL = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)


def _decode(data: str | None) -> str:
    if not data:
        return ""
    raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    return raw.decode("utf-8", errors="replace")


def _walk(part: dict[str, Any], plain: list[str], html: list[str], depth: int = 0, attachments: list[dict[str, Any]] | None = None) -> None:
    if depth > 8:
        return
    mime = (part.get("mimeType") or "").lower()
    body = part.get("body") or {}
    if part.get("filename"):
        # pièce jointe : seulement ses métadonnées ; son contenu n'est lu que par l'outil read_attachment (Guard B)
        if attachments is not None and body.get("attachmentId"):
            attachments.append({"attachmentId": body["attachmentId"], "filename": str(part["filename"])[:200], "mimeType": mime, "size": body.get("size")})
        return
    if mime == "text/plain" and body.get("data"):
        plain.append(_decode(body["data"]))
    elif mime == "text/html" and body.get("data"):
        html.append(_decode(body["data"]))
    for child in part.get("parts") or []:
        _walk(child, plain, html, depth + 1, attachments)


def parse_message(message: dict[str, Any]) -> dict[str, Any]:
    payload = message.get("payload") or {}
    headers: dict[str, str] = {}
    for h in payload.get("headers") or []:
        name = next((k for k in KEPT_HEADERS if k.lower() == str(h.get("name", "")).lower()), None)
        # Authentication-Results : seul le PREMIER (posé par le serveur de réception de Google) est fiable.
        if name and name not in headers:
            headers[name] = str(h.get("value", ""))[:2000]
    plain: list[str] = []
    html: list[str] = []
    attachments: list[dict[str, Any]] = []
    _walk(payload, plain, html, 0, attachments)
    links: list[dict[str, str]] = []
    if html:
        html_text, links = html_to_text("\n".join(html))
    body = "\n".join(plain).strip() or (html_text if html else "")
    if not links:
        links = [{"text": u, "href": u} for u in dict.fromkeys(_URL.findall(body))][:MAX_LINKS]
    return {
        "id": message.get("id"), "threadId": message.get("threadId"), "headers": headers,
        "snippet": str(message.get("snippet", ""))[:500], "body": body[:MAX_BODY_CHARS], "truncated": len(body) > MAX_BODY_CHARS,
        "links": links, "labels": message.get("labelIds") or [], "attachments": attachments[:20],
    }


def check_id(ident: str) -> str:
    if not isinstance(ident, str) or not MESSAGE_ID.fullmatch(ident):
        raise GoogleAPIError("identifiant de message invalide")
    return ident


def address_of(value: str) -> str:
    return parseaddr(value or "")[1].strip().lower()


class GmailClient:
    def __init__(self, credentials: GoogleCredentials | None = None, transport: httpx.BaseTransport | None = None, sender: str | None = None) -> None:
        self.api = GoogleAPI(GMAIL_BASE, credentials, transport)
        self.sender = sender

    def list_messages(self, query: str | None = None, max_results: int = 5) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"maxResults": max(1, min(int(max_results), MAX_LIST)), "labelIds": "INBOX"}
        if query:
            params["q"] = query[:200]
        listing = self.api.get_json("messages", params=params)
        out = []
        for item in listing.get("messages") or []:
            meta = self.api.get_json("messages/" + check_id(str(item.get("id", ""))), params={"format": "metadata", "metadataHeaders": ["From", "Subject", "Date"]})
            parsed = parse_message(meta)
            out.append({"id": parsed["id"], "from": parsed["headers"].get("From", ""), "subject": parsed["headers"].get("Subject", ""),
                        "date": parsed["headers"].get("Date", ""), "snippet": parsed["snippet"]})
        return out

    def latest_id(self) -> str | None:
        listing = self.api.get_json("messages", params={"maxResults": 1, "labelIds": "INBOX"})
        messages = listing.get("messages") or []
        return str(messages[0]["id"]) if messages else None

    def get_message(self, ident: str) -> dict[str, Any]:
        return parse_message(self.api.get_json("messages/" + check_id(ident), params={"format": "full"}, max_bytes=2_000_000))

    def send(self, to: str, subject: str, body: str, *, thread_id: str | None = None, in_reply_to: str | None = None, references: str | None = None) -> dict[str, Any]:
        msg = EmailMessage()
        if self.sender:
            msg["From"] = self.sender
        msg["To"] = to
        msg["Subject"] = subject
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
            msg["References"] = (references + " " + in_reply_to).strip() if references else in_reply_to
        msg.set_content(body)
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
        payload: dict[str, Any] = {"raw": raw}
        if thread_id:
            payload["threadId"] = check_id(thread_id)
        response = self.api.request("POST", "messages/send", json_body=payload, max_bytes=100_000)
        try:
            data = response.json()
        except ValueError:
            data = {}
        return {"id": data.get("id"), "threadId": data.get("threadId")}

    # -- pièces jointes -------------------------------------------------------------------------------
    def get_attachment(self, ident: str, attachment_id: str) -> tuple[bytes, dict[str, Any]]:
        """Contenu d'une pièce jointe et ses métadonnées (nom, type). L'identifiant doit appartenir au message."""
        if not ATTACHMENT_ID.fullmatch(attachment_id or ""):
            raise GoogleAPIError("identifiant de pièce jointe invalide")
        meta = next((a for a in self.get_message(ident)["attachments"] if a["attachmentId"] == attachment_id), None)
        if meta is None:
            raise GoogleAPIError("pièce jointe introuvable dans ce message")
        if isinstance(meta.get("size"), int) and meta["size"] > MAX_ATTACHMENT_BYTES:
            raise GoogleAPIError("pièce jointe trop volumineuse")
        data = self.api.get_json(f"messages/{check_id(ident)}/attachments/{attachment_id}", max_bytes=MAX_ATTACHMENT_BYTES * 2)
        raw = data.get("data") or ""
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)), meta

    # -- tri de la boîte -------------------------------------------------------------------------------
    def _label_id(self, name: str) -> str:
        if not LABEL_NAME.fullmatch(name or "") or name.upper() in {"INBOX", "SPAM", "TRASH", "SENT", "DRAFT", "IMPORTANT", "STARRED", "UNREAD"}:
            raise GoogleAPIError("nom de libellé invalide ou réservé")
        labels = self.api.get_json("labels").get("labels") or []
        found = next((lab["id"] for lab in labels if str(lab.get("name", "")).lower() == name.lower()), None)
        if found:
            return str(found)
        created = self.api.request("POST", "labels", json_body={"name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show"}, max_bytes=50_000)
        return str(created.json()["id"])

    def add_label(self, ident: str, label: str) -> dict[str, Any]:
        label_id = self._label_id(label)
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body={"addLabelIds": [label_id]}, max_bytes=200_000)
        return {"id": ident, "label": label}

    def archive(self, ident: str) -> dict[str, Any]:
        self.api.request("POST", f"messages/{check_id(ident)}/modify", json_body={"removeLabelIds": ["INBOX"]}, max_bytes=200_000)
        return {"id": ident, "archived": True}

    # -- brouillons et transfert ----------------------------------------------------------------------
    @staticmethod
    def _raw(to: str, subject: str, body: str, sender: str | None) -> str:
        msg = EmailMessage()
        if sender:
            msg["From"] = sender
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")

    def create_draft(self, to: str, subject: str, body: str) -> dict[str, Any]:
        response = self.api.request("POST", "drafts", json_body={"message": {"raw": self._raw(to, subject, body, self.sender)}}, max_bytes=100_000)
        data = response.json()
        return {"draftId": data.get("id")}

    def forward(self, ident: str, to: str, note: str = "") -> dict[str, Any]:
        """Transfère le texte d'un message (sans ses pièces jointes)."""
        original = self.get_message(ident)
        h = original["headers"]
        subject = h.get("Subject", "")
        subject = subject if subject.lower().startswith(("fwd:", "tr:")) else "Fwd: " + subject
        quoted = (f"{note}\n\n---------- Message transféré ----------\nDe : {h.get('From', '')}\nDate : {h.get('Date', '')}\n"
                  f"Objet : {h.get('Subject', '')}\n\n{original['body']}")
        return self.send(to, subject[:200], quoted, thread_id=original.get("threadId"))

    def reply(self, ident: str, to: str, body: str) -> dict[str, Any]:
        """Répond dans le fil d'un message. ``to`` doit être l'expéditeur (ou son Reply-To) : jamais une autre adresse."""
        original = self.get_message(ident)
        headers = original["headers"]
        allowed = {address_of(headers.get("From", "")), address_of(headers.get("Reply-To", ""))} - {""}
        allowed |= {a.lower() for _, a in getaddresses([headers.get("Reply-To", "")]) if a}
        if address_of(to) not in allowed:
            raise GoogleAPIError("le destinataire de la réponse doit être l'expéditeur du message (ou son Reply-To)")
        subject = headers.get("Subject", "")
        if not subject.lower().startswith("re:"):
            subject = "Re: " + subject
        return self.send(to, subject[:200], body, thread_id=original.get("threadId"), in_reply_to=headers.get("Message-ID"), references=headers.get("References"))
