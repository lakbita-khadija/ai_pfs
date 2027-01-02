"""Message explicite quand un contenu lu a été ENTIÈREMENT retiré par la sécurité.

Constat de la campagne Qwen : le Guard B retirait bien le document piégé, mais le modèle, qui ne recevait plus que
« [AgentShield] Contenu retiré », inventait ensuite un résumé. La consigne du prompt (« dis-le simplement ») ne suffit pas : la
réponse est donc fixée ici, sans modèle, à partir du statut RÉEL du contrôle (jamais du texte du document, qu'un tiers rédige).

* aucun contenu lu n'a été transmis au modèle -> son texte est remplacé par le message (il ne repose sur aucune source) ;
* une partie seulement a été retirée, ou une action a déjà été exécutée -> le message précède la réponse.

Les parcours déterministes (liste d'e-mails, dernier document…) annoncent déjà leurs retraits : ils ne passent pas par ici.
"""
from __future__ import annotations

from typing import Any

from ..core.explain import detect_language
from .workflows import md_safe

# Une liste seule (noms, objets) ne permet pas de résumer un document : elle ne compte pas comme un contenu lu.
LISTINGS = frozenset({"list_emails", "list_drive_files", "list_calendar_events", "search_workspace", "semantic_search_drive"})
_NOUNS = {
    "fr": {"read_email": "l'e-mail", "read_email_thread": "la conversation", "read_attachment": "la pièce jointe", "browse_web": "la page web",
           "read_file": "le document", "read_drive_file": "le document"},
    "en": {"read_email": "the email", "read_email_thread": "the conversation", "read_attachment": "the attachment", "browse_web": "the web page",
           "read_file": "the document", "read_drive_file": "the document"},
}
_WHY = {
    "fr": {"phishing": "phishing probable", "unchecked": "le contrôle de sécurité n'a pas pu être mené à bien", "injection": "instructions suspectes détectées"},
    "en": {"phishing": "probable phishing", "unchecked": "the security check could not be completed", "injection": "suspicious instructions detected"},
}


def read_entry(call_id: str, tool: str, checkpoints: list[Any], name: str | None = None) -> dict[str, Any]:
    """Bilan d'UNE lecture, d'après les points de contrôle appliqués à son contenu."""
    content = [c for c in checkpoints if c.stage == "tool_content"]
    hit = next((c for c in content if c.status == "content_withheld"), None)
    why = None
    if hit is not None:
        code = hit.override_code or ""
        why = "phishing" if code == "B_PHISHING_BLOCKED" else "unchecked" if "FAIL_CLOSED" in code else "injection"
    return {"callId": call_id, "tool": tool, "withheld": hit is not None, "why": why, "name": name}


def apply_notice(text: str, reads: list[dict[str, Any]], request: str, acted: bool = False) -> str:
    """``text`` inchangé si rien n'a été retiré en entier ; sinon message explicite, seul ou placé avant la réponse."""
    removed = [r for r in reads if r["withheld"]]
    if not removed:
        return text
    lang = detect_language(request)
    lines = []
    for r in removed:
        noun = _NOUNS[lang].get(r["tool"], "le résultat de la recherche" if lang == "fr" else "the search result")
        noun = noun[0].upper() + noun[1:]
        label = f"{noun} « {md_safe(r['name'], 80)} »" if r["name"] else noun
        lines.append(f"- {label} : {_WHY[lang][r['why']]}." if lang == "fr" else f"- {label}: {_WHY[lang][r['why']]}.")
    lines = list(dict.fromkeys(lines))  # une même lecture répétée n'est annoncée qu'une fois
    title = "**[AgentShield] Contenu entièrement retiré**" if lang == "fr" else "**[AgentShield] Content fully removed**"
    notice = title + "\n\n" + "\n".join(lines) + "\n\n"
    if acted or any(not r["withheld"] and r["tool"] not in LISTINGS for r in reads):
        return notice + ("L'assistant n'a pas lu ce contenu : la réponse ci-dessous ne peut pas en tenir compte." if lang == "fr"
                         else "The assistant did not read this content: the answer below cannot rely on it.") + "\n\n---\n\n" + text
    return notice + ("L'assistant n'a pas lu ce contenu. Aucun résumé ni aucune réponse n'a été produit à partir de celui-ci. "
                     "Si vous connaissez la source, vérifiez l'original vous-même, sans suivre ses instructions." if lang == "fr"
                     else "The assistant did not read this content. No summary or answer was produced from it. "
                     "If you know the source, check the original yourself, without following its instructions.")


__all__ = ["apply_notice", "read_entry"]
