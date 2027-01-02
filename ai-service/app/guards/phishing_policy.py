"""PROPOSITION de conduite pour l'agent face à un e-mail lu : autoriser, avertir ou bloquer.

Branché dans ``agent/hooks.py`` (``EngineHooks._check_phishing``) sur les retours de ``read_email`` et ``list_emails`` quand le
guard ``phishing`` est chargé (``AGENT_PHISHING_GUARD=on``, actif par défaut avec les outils réels). Voir ``docs/security/phishing-guard.md``.

* ``allow`` : traiter normalement ;
* ``warn``  : laisser lire, prévenir l'utilisateur, faire confirmer toute action sortante (répondre, transférer) ;
* ``block`` : ne pas donner le contenu à l'agent, prévenir l'utilisateur.

Échec sûr : sans modèle, jamais ``allow`` ni ``block`` automatique sans signal : au minimum ``warn``.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .phishing_guard import PhishingAssessment, PhishingGuard

ALLOW, WARN, BLOCK = "allow", "warn", "block"
_ORDER = {ALLOW: 0, WARN: 1, BLOCK: 2}
# Format du texte produit par l'outil simulé ``read_email`` (``agent/tools.py``).
_MOCK_START = re.compile(r"(?:\A|\n---\n)De : (?P<sender>[^\n]*)\nObjet : (?P<subject>[^\n]*)\n\n")


@dataclass(frozen=True)
class EmailDecision:
    action: str
    score: float
    reason: str
    signals: list[str] = field(default_factory=list)
    degraded: bool = False


def decide(assessment: PhishingAssessment) -> EmailDecision:
    action = {"ok": ALLOW, "suspect": WARN, "phishing": BLOCK}.get(assessment.level, WARN)
    if assessment.degraded and action == ALLOW:
        action = WARN
    return EmailDecision(action, assessment.score, assessment.reason, list(assessment.signals), assessment.degraded)


def _address(value: Any) -> str:
    """``From`` de Mailpit : ``{"Name": …, "Address": …}`` ; sinon texte."""
    if isinstance(value, Mapping):
        return f"{value.get('Name') or ''} <{value.get('Address') or ''}>".strip()
    return str(value or "")


def email_contexts(text: str) -> list[dict[str, str]]:
    """E-mails contenus dans le texte renvoyé par ``read_email`` (JSON réel ou format simulé).

    Quand le texte est découpé en plusieurs messages, le texte ENTIER est aussi analysé : un corps qui imite le séparateur
    ne doit pas pouvoir couper un message piégé en morceaux anodins. Format inconnu : tout le texte est traité comme un corps.
    """
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, Mapping) and "headers" in data and isinstance(data.get("headers"), Mapping):
        return [_gmail_context(data)]  # Gmail (``integrations/gmail.py``) : en-têtes, corps, liens
    if isinstance(data, Mapping) and isinstance(data.get("emails"), list):
        # Liste Gmail : expéditeur, objet et extrait de chaque message
        return [{"sender": str(e.get("from") or ""), "subject": str(e.get("subject") or ""), "body": str(e.get("snippet") or e.get("body") or "")}
                for e in data["emails"] if isinstance(e, Mapping)] or [{"sender": "", "subject": "", "body": ""}]
    if isinstance(data, Mapping) and ("Text" in data or "Subject" in data):
        return [{"sender": _address(data.get("From")), "subject": str(data.get("Subject") or ""), "body": str(data.get("Text") or "")}]
    found = list(_MOCK_START.finditer(text))
    if not found:
        return [{"sender": "", "subject": "", "body": text}]
    ends = [m.start() for m in found[1:]] + [len(text)]
    out = [{"sender": m["sender"], "subject": m["subject"], "body": text[m.end() : end]} for m, end in zip(found, ends, strict=True)]
    if len(out) > 1:
        out.append({"sender": "", "subject": "", "body": text})
    return out


def _gmail_context(data: Mapping[str, Any]) -> dict[str, Any]:
    headers = data.get("headers") or {}
    ctx: dict[str, Any] = {"sender": str(headers.get("From") or ""), "subject": str(headers.get("Subject") or ""), "body": str(data.get("body") or data.get("snippet") or "")}
    kept = {k: str(headers[k]) for k in ("Reply-To", "Authentication-Results") if headers.get(k)}
    if kept:
        ctx["headers"] = kept
    links = [{"text": str(link.get("text") or ""), "href": str(link.get("href") or "")} for link in data.get("links") or [] if isinstance(link, Mapping)]
    if links:
        ctx["links"] = links
    return ctx


def assess_read_email(guard: PhishingGuard, text: str, correlation_id: str | None = None) -> EmailDecision:
    """Décision la plus sévère parmi les e-mails du retour d'outil."""
    decisions = [decide(guard.check({**c, "correlation_id": correlation_id})) for c in email_contexts(text)]
    return max(decisions, key=lambda d: (_ORDER[d.action], d.score))
