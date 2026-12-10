"""Blocs de rédaction : séparation structurée du texte conversationnel et du contenu rédigé.

Le modèle reçoit un protocole explicite (``DRAFT_INSTRUCTION``) : une courte phrase conversationnelle, puis UN bloc
délimité ``````redaction`` contenant des en-têtes ``clé: valeur`` (type, destinataire, objet), une ligne ``---`` et le
corps. ``split_composition`` lit ce protocole de façon déterministe (aucune devinette sur du texte libre) APRÈS le
Guard D : le contenu structuré est donc déjà masqué. En l'absence de bloc conforme, la réponse reste inchangée
(compatibilité avec les réponses existantes).

Le bloc n'autorise aucune action : l'envoi d'un e-mail passe toujours par ``send_email`` (Guard C + D, moteur,
approbation humaine liée à l'empreinte exacte des paramètres).
"""
from __future__ import annotations

import re
from typing import Any

DRAFT_INSTRUCTION = (
    " Quand l'utilisateur te demande de RÉDIGER un contenu sans l'envoyer (e-mail, réponse à un e-mail, message, lettre de "
    "motivation, compte rendu, document), écris d'abord une phrase courte, puis place le contenu rédigé dans un seul bloc de ce format exact :\n"
    "```redaction\ntype: email\ndestinataire: adresse exacte si elle est connue, sinon omets cette ligne\nobjet: objet du message\n---\n"
    "corps complet du contenu\n```\n"
    "Valeurs de type : email, message, lettre, compte_rendu, document. Pour un type autre qu'email, utilise titre au lieu d'objet "
    "et omets destinataire. N'ajoute rien après le bloc. Pour modifier un contenu déjà rédigé, renvoie un nouveau bloc complet."
)

KINDS = {
    "email": "email", "e-mail": "email", "mail": "email", "courriel": "email", "reponse": "email", "réponse": "email",
    "message": "message", "lettre": "lettre", "lettre_de_motivation": "lettre", "compte_rendu": "compte_rendu",
    "compte-rendu": "compte_rendu", "document": "document",
}
HEADER_KEYS = {
    "type": "kind", "destinataire": "to", "à": "to", "a": "to", "to": "to",
    "objet": "subject", "subject": "subject", "titre": "title", "title": "title",
}
FENCE = re.compile(r"```[ \t]*(?:redaction|rédaction|draft)[ \t]*\n(?P<body>.*?)\n?```", re.IGNORECASE | re.DOTALL)
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MAX_BODY = 20_000
MAX_LINE = 300


def split_composition(text: str) -> tuple[str, dict[str, Any] | None]:
    """Renvoie ``(texte conversationnel, composition | None)``. Un seul bloc est accepté ; plusieurs : aucun n'est extrait."""
    if not text:
        return text, None
    blocks = list(FENCE.finditer(text))
    if len(blocks) != 1:
        return text, None
    block = blocks[0]
    composition = _parse(block["body"])
    if composition is None:
        return text, None
    intro = (text[: block.start()].rstrip() + "\n\n" + text[block.end():].lstrip()).strip()
    return intro, composition


def _parse(raw: str) -> dict[str, Any] | None:
    lines = raw.replace("\r\n", "\n").split("\n")
    headers: dict[str, str] = {}
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line == "---":
            i += 1
            break
        if not line and not headers:
            i += 1
            continue
        key, sep, value = line.partition(":")
        name = HEADER_KEYS.get(key.strip().casefold())
        if not sep or name is None:
            break  # première ligne qui n'est pas un en-tête : début du corps
        headers[name] = value.strip()[:MAX_LINE]
        i += 1
    body = "\n".join(lines[i:]).strip()
    if not body or len(body) > MAX_BODY:
        return None
    kind = KINDS.get(headers.get("kind", "document").casefold().replace(" ", "_"), "document")
    out: dict[str, Any] = {"kind": kind, "body": body}
    to = headers.get("to", "")
    if kind == "email" and EMAIL.fullmatch(to):
        out["to"] = to
    subject = headers.get("subject") or headers.get("title")
    if subject and "\n" not in subject:
        out["subject"] = subject
    return out


__all__ = ["DRAFT_INSTRUCTION", "split_composition"]
