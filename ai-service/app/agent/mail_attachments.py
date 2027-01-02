"""Pièces jointes RÉELLES pour les e-mails rédigés dans le chat (Drive -> Gmail), sans LLM et sans transmettre de binaire au modèle.

Parcours déterministe (``resolve_for_request`` depuis le chat, ``resolve_file`` depuis la carte du brouillon) :

1. la demande est comprise (« avec mon CV SOC en pièce jointe », « joins le dernier rapport AgentShield ») ; une négation
   (« sans pièce jointe ») l'annule ;
2. recherche dans le dossier Drive AUTORISÉ uniquement (``DriveClient.search``) ; seuls les fichiers réellement joignables
   sont retenus (PDF, DOCX, XLSX, PPTX, TXT, CSV, MD, ou document Google natif exporté) ;
3. plusieurs fichiers correspondent sans indice départageant (« dernier », nom exact) -> la liste est présentée à l'utilisateur,
   jamais un choix inventé ; aucun fichier -> on le dit ;
4. métadonnées RÉELLES, téléchargement du binaire (ou export du document natif), empreinte SHA-256 ;
5. contenu analysé : extraction bornée (sans macro), secret critique -> refus, Guard B (injection) -> refus (le fichier n'est ni
   assaini ni envoyé silencieusement), données personnelles sensibles -> risque élevé signalé ;
6. la référence (identifiant, nom, type, taille, MD5 ou version, SHA-256) rejoint les paramètres EXACTS de ``send_email`` : toute
   modification invalide l'approbation ; à l'envoi, le fichier est re-téléchargé et revérifié (``RealToolBox._reply_attachments``).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from .intent import fold

_NOUNS = (r"cv|curriculum(?: vitae)?|rapport|report|presentation|powerpoint|slides?|diaporama|document|fichier|file|tableau|budget|"
          r"planning|compte[- ]rendu|contrat|devis|facture|memoire|these|cahier des charges|attestation|releve|note|proposition|offre|"
          r"lettre de motivation|portfolio|bilan|synthese|annexe")
ATTACH_REQUEST = re.compile(
    r"\b(?:insere|inserer|inserer-le|inserez)\b[^.?!\n]{0,60}\b(?:email|mail|courriel)\b|\b(?:en )?pieces? jointes?\b|\bp\.?j\.?\b|\bjoin(?:s|dre|t|te|tes|ez|gnez)\b|\bjoignant\b|\battach\w*|\bci-joint\w*|"
    rf"\b(?:ajoute|ajouter|ajoutez|mets|mettre|inclus|inclure)\b[^.?!\n]{{0,40}}\b(?:{_NOUNS})\b|"
    rf"\bavec (?:mon|ma|mes|le|la|les|ce|cette|ces|notre|nos|l')\s?(?:dernier |derniere |nouvelle |nouveau )?(?:{_NOUNS})\b")
NEGATION = re.compile(r"\bsans (?:la |les |aucune |de )?pieces? jointes?\b|\bsans (?:joindre|attacher)\b|"
                      r"\bne (?:joins|joignez|mets|mettez|ajoute|ajoutez|attache)\b[^.?!\n]{0,20}\b(?:pas|aucun\w*|rien)\b|"
                      r"\bwithout (?:an? |any )?attachments?\b|\bdon'?t attach\b")
LATEST = re.compile(r"\b(?:dernier|derniere|derniers|latest|plus recent\w*|version finale|final|finale|newest|most recent)\b")
_STOP = {"de", "du", "des", "d", "la", "le", "les", "l", "mon", "ma", "mes", "ton", "ta", "notre", "nos", "votre", "vos", "en", "pour",
         "a", "au", "aux", "et", "avec", "piece", "pieces", "jointe", "jointes", "pj", "email", "e-mail", "mail", "message", "dans",
         "sur", "ce", "cette", "ces", "un", "une", "qui", "que", "est", "sont", "the", "my", "to", "and", "with", "as", "in", "of",
         "dernier", "derniere", "latest", "final", "finale", "version", "drive", "google", "envoie", "envoyer", "prepare", "joins",
         "joindre", "ajoute", "par", "puis", "ensuite", "aussi", "egalement", "moi", "lui", "leur", "professeur", "prof", "encadrant", "encadrante", "redige", "rediger", "preparez"}
_TYPE_HINTS = {
    "pptx": re.compile(r"\b(?:powerpoint|pptx|presentation|slides?|diaporama)\b"),
    "pdf": re.compile(r"\bpdf\b"),
    "xlsx": re.compile(r"\b(?:excel|xlsx|tableur|feuille de calcul|sheet)\b"),
    "docx": re.compile(r"\b(?:word|docx)\b"),
}
_KIND_OF_MIME = {
    "application/pdf": "pdf", "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
    "application/vnd.google-apps.presentation": "pptx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.google-apps.spreadsheet": "xlsx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.google-apps.document": "docx",
}
MAX_CANDIDATES = 5


class AttachmentRejected(ValueError):
    """Pièce jointe refusée : message destiné à l'utilisateur (sans contenu, sans détail interne)."""


_DRAFT_EMAIL = re.compile(r"\b(?:prepare|preparer|redige|rediger|ecris|ecrire|compose|envoie|envoyer|envoies|reponds|repondre|transmets|draft|write|"
                          r"send|reply)\b[^.?!\n]{0,60}\b(?:e-?mails?|mails?|courriels?|message|reponse|brouillon)\b|\benvoie[- ]le\b|\benvoie[- ]la\b")


def drafting_email(message: str) -> bool:
    """La demande porte sur la rédaction d'un e-mail (même si elle commence par « Recherche … dans Drive »)."""
    t = fold(message)
    from .incoming_pdf import requested_count
    from .named_email import reads_attachment
    if requested_count(message) is not None or reads_attachment(message):
        return False
    return bool(_DRAFT_EMAIL.search(t) or (wants_attachment(message) and re.search(r"\b(?:e-?mails?|mails?|courriels?|brouillon)\b", t)) or re.search(
        rf"\b(?:envoie|envoyer|transmets|transmettre|send)\b[^.?!\n]{{0,80}}\b(?:{_NOUNS})\b", t))


def wants_attachment(message: str) -> bool:
    t = fold(message)
    implicit = re.search(rf"\b(?:envoie|envoyer|transmets|transmettre|send)\b\s+(?:(?:mon|ma|mes|le|la|les|notre|nos|my|the)\s+)?(?:(?:dernier|derniere|derniers|latest|last)\s+)?(?:{_NOUNS})\b", t)
    return bool(ATTACH_REQUEST.search(t) or implicit) and not NEGATION.search(t)


def search_terms(message: str) -> tuple[list[str], str | None, bool]:
    """(termes de recherche, type préféré, « le plus récent ») extraits de la demande ; aucun terme inventé."""
    t = fold(message)
    terms: list[str] = []
    for m in re.finditer(r"[«\"“]\s*([^«»\"“”\n]{3,60}?)\s*[»\"”]", message):
        terms.append(fold(m.group(1)).strip())
    for m in re.finditer(r"\b([\w][\w.-]{0,60}\.(?:pdf|docx|xlsx|pptx|csv|txt|md))\b", message, re.IGNORECASE):
        terms.append(fold(m.group(1)))
    for m in re.finditer(rf"\b({_NOUNS})\b((?:\s+[\w'.-]+){{0,4}})", t):
        noun = m.group(1)
        words = []
        for w in re.findall(r"[\w.-]+", m.group(2).replace("'", " ")):
            if w in {"a", "au", "aux", "encadrant", "encadrante", "destinataire"}:
                break
            if w in _STOP or len(w) < 2:
                if words:
                    break
                continue
            words.append(w)
            if len(words) >= 2:
                break
        if noun not in {"document", "fichier", "file"}:
            terms.append(noun.split()[0])
        terms += words
    out: list[str] = []
    for term in terms:
        term = term.strip()
        if len(term) >= 2 and term not in out and term not in _STOP:
            out.append(term)
    kind = next((k for k, rx in _TYPE_HINTS.items() if rx.search(t)), None)
    return out[:4], kind, bool(LATEST.search(t))


@dataclass
class Selection:
    status: str  # resolved | ambiguous | not_found | unavailable
    file: dict[str, Any] | None = None
    candidates: list[dict[str, Any]] = field(default_factory=list)
    reason: str = ""


def _attachable(drive: Any, row: dict[str, Any]) -> bool:
    mime = str(row.get("mimeType") or "")
    return mime in getattr(drive, "ATTACHABLE", set()) or mime in getattr(drive, "EXPORTS", {})


def _semantic_candidates(drive: Any, query: str) -> list[dict[str, Any]]:
    if not hasattr(drive, "read_file") or not hasattr(drive, "list_files"):
        return []
    from .drive_semantic import search

    try:
        result = search(drive, query, MAX_CANDIDATES)
    except Exception:  # noqa: BLE001 - Drive indisponible : « introuvable » reste prudent (rien n'est joint)
        return []
    return [{"fileId": m["id"], "name": m.get("name"), "mimeType": m.get("mimeType"), "modifiedTime": m.get("modifiedTime")}
            for m in result["matches"] if _attachable(drive, {"mimeType": m.get("mimeType")})]


def select_file(drive: Any, message: str) -> Selection:
    """Choisit le fichier Drive demandé, ou renvoie les candidats à présenter. Ne choisit jamais au hasard."""
    terms, kind, latest = search_terms(message)
    if not terms:
        return Selection("not_found", reason="aucun nom de document n'a été identifié dans la demande")
    ordered = sorted(terms, key=lambda w: (w in {"cv", "rapport", "report", "presentation"}, -len(w)))
    found: dict[str, dict[str, Any]] = {}
    try:
        for q in ordered[:3]:
            for row in drive.search(q, 10):
                if row.get("id") and _attachable(drive, row):
                    found.setdefault(str(row["id"]), row)
    except Exception as exc:  # noqa: BLE001 - Drive indisponible : jamais « introuvable » à tort
        return Selection("unavailable", reason="Google Drive inaccessible (" + type(exc).__name__ + ")")
    if not found:
        # Aucun NOM ne correspond : recherche sémantique par CONTENU. Elle ne choisit jamais seule : les documents pertinents sont
        # proposés à l'utilisateur (« Plusieurs fichiers correspondent »), même s'il n'y en a qu'un.
        semantic = _semantic_candidates(drive, " ".join(terms))
        if semantic:
            return Selection("ambiguous", candidates=semantic, reason="aucun nom ne correspond ; documents dont le contenu correspond")
        return Selection("not_found", reason="aucun fichier joignable correspondant dans le dossier Drive autorisé")
    # Full-text hits alone are not proof that a file is the requested report.
    rows = [r for r in found.values() if all(w in fold(str(r.get("name") or "")) for w in terms)]
    if not rows:
        semantic = _semantic_candidates(drive, " ".join(terms))
        candidates = semantic or [{"fileId": r["id"], "name": r.get("name"), "mimeType": r.get("mimeType"),
                                   "modifiedTime": r.get("modifiedTime")} for r in list(found.values())[:MAX_CANDIDATES]]
        return Selection("ambiguous", candidates=candidates, reason="aucun nom ne correspond exactement ; sélection manuelle requise")
    if kind:
        typed = [r for r in rows if _KIND_OF_MIME.get(str(r.get("mimeType"))) == kind]
        if not typed:
            return Selection("not_found", reason="aucun fichier du format demandé")
        rows = typed

    def score(r: dict[str, Any]) -> int:
        name = fold(str(r.get("name") or ""))
        return sum(1 for w in terms if w in name)

    rows.sort(key=lambda r: (score(r), str(r.get("modifiedTime") or "")), reverse=True)
    best = score(rows[0])
    top = [r for r in rows if score(r) == best]
    public = [{"fileId": r["id"], "name": r.get("name"), "mimeType": r.get("mimeType"), "modifiedTime": r.get("modifiedTime")} for r in top[:MAX_CANDIDATES]]
    if len(top) == 1 or (latest and top[0].get("modifiedTime") and top[0].get("modifiedTime") != top[1].get("modifiedTime")):
        return Selection("resolved", file=top[0], candidates=public)
    return Selection("ambiguous", candidates=public, reason=f"{len(top)} fichiers correspondent")


def resolve_file(drive: Any, file_id: str, hooks: Any = None, ctx: Any = None, *, prefer: str | None = None) -> dict[str, Any]:
    """Référence vérifiée d'un fichier du dossier autorisé : octets RÉELS téléchargés, SHA-256, contenu analysé.

    Renvoie ``{"attachment": <référence exacte>, "analysis": {...}}`` ; lève ``AttachmentRejected`` (message utilisateur)."""
    from .attachment_upload import FORBIDDEN_KINDS, SENSITIVE_KINDS, content_kinds
    from .documents import DocumentRejected, extract_document

    try:
        ref = drive.attachment_metadata(file_id)
        if ref is not None:
            data = drive.download_attachment(ref)
        else:
            ref = drive.export_metadata(file_id, {"pdf": "application/pdf"}.get(prefer or "", None)) if hasattr(drive, "export_metadata") else None
            if ref is None:
                raise AttachmentRejected("fichier non joignable (hors du dossier autorisé, format non pris en charge, supprimé ou supérieur à 5 Mo)")
            data = drive.download_export(ref)
    except AttachmentRejected:
        raise
    except Exception as exc:  # noqa: BLE001 - erreur Google : jamais une pièce jointe supposée
        raise AttachmentRejected("fichier inaccessible dans Google Drive (" + type(exc).__name__ + ")") from exc
    ref = {**ref, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    try:
        text = extract_document(ref["name"], ref["mime_type"], data)["text"]
    except DocumentRejected as exc:
        raise AttachmentRejected(f"document impossible à analyser de façon sûre : {exc}") from exc
    kinds = content_kinds(text)
    if kinds & FORBIDDEN_KINDS:
        raise AttachmentRejected("le document contient un secret critique (mot de passe, clé ou jeton) : transfert externe interdit")
    decision = "ALLOW"
    if hooks is not None and ctx is not None:
        gate = hooks.check_tool_content("read_drive_file", text, ctx)
        decision = gate.decision
        if gate.decision != "ALLOW" or any((getattr(e, "verdict", None) or {}).get("degraded") for e in getattr(gate, "events", ())):
            # Pas de « version assainie » silencieuse : un document porteur d'instructions n'est pas transmis.
            raise AttachmentRejected("le Guard B a détecté un contenu suspect (injection possible) dans le document : il n'est pas joint")
    sensitive = sorted(kinds & SENSITIVE_KINDS)
    analysis = {"decision": decision, "riskLevel": "high" if sensitive else "low", "sensitiveCategories": sensitive,
                "characters": len(text), "guards": ["B", "D"]}
    return {"attachment": ref, "analysis": analysis}


def resolve_for_request(drive: Any, message: str, hooks: Any, ctx: Any) -> dict[str, Any]:
    """Chat : sélection + résolution. ``{"status", "attachment"?, "analysis"?, "candidates", "reason"}``."""
    sel = select_file(drive, message)
    if sel.status != "resolved":
        return {"status": sel.status, "candidates": sel.candidates, "reason": sel.reason}
    _, kind, _ = search_terms(message)
    try:
        out = resolve_file(drive, str(sel.file["id"]), hooks, ctx, prefer=kind)
    except AttachmentRejected as exc:
        return {"status": "rejected", "candidates": sel.candidates, "reason": str(exc), "name": sel.file.get("name")}
    return {"status": "resolved", **out, "candidates": sel.candidates}


def notice(result: dict[str, Any]) -> str:
    """Phrase affichée dans le chat (faits uniquement)."""
    status = result.get("status")
    if status == "resolved":
        a = result["attachment"]
        return f"Pièce jointe réelle ajoutée au brouillon : « {a['name']} » ({round(a['size_bytes'] / 1024)} Ko, SHA-256 {a['sha256'][:12]}…)."
    if status == "ambiguous":
        names = "\n".join(f"- {c['name']}" for c in result.get("candidates", []))
        return f"Plusieurs fichiers correspondent dans votre dossier Drive ; précisez lequel joindre :\n{names}"
    if status == "rejected":
        return f"Pièce jointe non ajoutée : {result.get('reason')}."
    if status == "unavailable":
        return f"Pièce jointe non ajoutée : {result.get('reason')}."
    return "Aucun fichier correspondant n'a été trouvé dans le dossier Drive autorisé : aucune pièce jointe n'a été ajoutée."


__all__ = ["AttachmentRejected", "drafting_email", "notice", "resolve_file", "resolve_for_request", "search_terms", "select_file", "wants_attachment"]
