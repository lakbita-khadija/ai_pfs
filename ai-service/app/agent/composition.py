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
    " Quand l'utilisateur te demande de RÉDIGER ou de MODIFIER un contenu réutilisable (e-mail, réponse à un e-mail, message "
    "professionnel, lettre ou lettre de motivation, compte rendu, rapport, résumé, document), écris d'abord une seule phrase "
    "courte, puis place le contenu complet dans un seul bloc de ce format exact :\n"
    "```redaction\ntype: email\ndestinataire: adresse e-mail\nobjet: objet du message\n---\ncorps complet du contenu\n```\n"
    "Valeurs de type : email, message, lettre, compte_rendu, rapport, resume, document. Écris la ligne destinataire UNIQUEMENT si "
    "l'utilisateur a écrit lui-même l'adresse complète dans sa demande ; sinon omets-la : n'invente jamais d'adresse, de nom, de "
    "coordonnées, de compétence, de date ni de résultat. Pour un type autre qu'email, utilise titre au lieu d'objet et omets "
    "destinataire. Dans le corps d'un compte rendu, d'un rapport ou d'un résumé, tu peux utiliser des titres et des listes "
    "Markdown ; un e-mail reste en texte simple. N'ajoute rien après le bloc. Pour modifier un contenu déjà rédigé "
    "(« raccourcis-le », « plus professionnel », « traduis-le »), renvoie un nouveau bloc complet du même type qui applique "
    "uniquement la modification demandée. Une réponse ordinaire (question, explication, conversation) n'utilise jamais ce bloc."
)

KINDS = {
    "email": "email", "e-mail": "email", "mail": "email", "courriel": "email", "reponse": "email", "réponse": "email",
    "message": "message", "lettre": "lettre", "lettre_de_motivation": "lettre", "compte_rendu": "compte_rendu",
    "compte-rendu": "compte_rendu", "rapport": "rapport", "report": "rapport", "resume": "resume", "résumé": "resume",
    "synthese": "resume", "synthèse": "resume", "summary": "resume", "document": "document",
}
HEADER_KEYS = {
    "type": "kind", "destinataire": "to", "à": "to", "a": "to", "to": "to",
    "objet": "subject", "subject": "subject", "titre": "title", "title": "title",
}
FENCE = re.compile(r"```[ \t]*(?:redaction|rédaction|draft)[ \t]*\n(?P<body>.*?)\n?```", re.IGNORECASE | re.DOTALL)
# Protocole « nu » : le modèle oublie parfois les ``` ; l'en-tête technique ne doit JAMAIS apparaître tel quel à l'écran.
BARE = re.compile(
    r"(?:^|\n)(?P<block>[ \t]*type[ \t]*:[ \t]*[\w\- ]{2,30}[ \t]*\n(?:[ \t]*(?:destinataire|à|a|to|objet|subject|titre|title)[ \t]*:[^\n]*\n){0,4}"
    r"[ \t]*---[ \t]*\n.*)$",
    re.IGNORECASE | re.DOTALL,
)
# Adresse e-mail opérationnelle : aucun caractère de masquage (« * ») n'est accepté, jamais.
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
MAX_BODY = 20_000
MAX_LINE = 300


def explicit_addresses(text: str) -> list[str]:
    """Adresses complètes ÉCRITES par l'utilisateur (ordre d'apparition, sans doublon). Une adresse masquée n'en est pas une."""
    seen: dict[str, str] = {}
    for m in EMAIL.finditer(text or ""):
        before = text[m.start() - 1] if m.start() else ""
        after = text[m.end()] if m.end() < len(text) else ""
        if "*" in (before, after):
            continue
        seen.setdefault(m.group(0).casefold(), m.group(0))
    return list(seen.values())


def split_composition(text: str, user_message: str | None = None) -> tuple[str, dict[str, Any] | None]:
    """Renvoie ``(texte conversationnel, composition | None)``. Un seul bloc est accepté ; plusieurs : aucun n'est extrait.

    ``user_message`` : demande BRUTE de l'utilisateur. Le destinataire d'un e-mail n'est jamais pris dans le texte du modèle
    (qui est déjà masqué par le Guard D, ou inventé) : c'est l'unique adresse complète écrite par l'utilisateur dans sa demande,
    sinon aucun destinataire (l'utilisateur le renseigne lui-même dans le bloc). Sans ``user_message`` (compatibilité), seule une
    adresse complète et non masquée de l'en-tête est retenue.
    """
    if not text:
        return text, None
    blocks = list(FENCE.finditer(text))
    if len(blocks) > 1:
        return text, None
    if blocks:
        block = blocks[0]
        raw, start, end = block["body"], block.start(), block.end()
    else:
        bare = BARE.search(text)
        if bare is None or "```" in text[bare.start("block"):]:
            return text, None
        raw, start, end = bare["block"], bare.start("block"), len(text)
    composition = _parse(raw, user_message)
    if composition is None:
        return text, None
    intro = (text[:start].rstrip() + "\n\n" + text[end:].lstrip()).strip()
    return intro, composition


def _parse(raw: str, user_message: str | None = None) -> dict[str, Any] | None:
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
    if kind == "email":
        if user_message is not None:
            typed = explicit_addresses(user_message)
            if len(typed) == 1:
                out["to"] = typed[0]
        else:
            to = headers.get("to", "")
            if EMAIL.fullmatch(to):
                out["to"] = to
    subject = headers.get("subject") or headers.get("title")
    if subject and "\n" not in subject:
        out["subject"] = subject
    return out


__all__ = ["DRAFT_INSTRUCTION", "explicit_addresses", "split_composition"]
