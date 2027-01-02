"""Contrôle PAR ÉLÉMENT des listes renvoyées par les connecteurs (Gmail, Drive, Agenda) — Guard B (P0 Gmail, problème 2).

Cause racine corrigée : ``check_tool_content()`` transmettait la liste ENTIÈRE sérialisée au Guard B. Un seul message piégé faisait
passer le score de la liste au-dessus du seuil de blocage (0,92 > 0,90 dans la reproduction) : le moteur rendait BLOCK et TOUTE la
liste était retirée, y compris les messages légitimes. Le détecteur de phishing par message ne s'exécutait qu'après une décision
globale ALLOW / SANITIZE. Et quand la décision globale était SANITIZE, le texte renvoyé au modèle était encapsulé dans
``<untrusted_content>`` : ce n'était plus du JSON, et les parcours structurés (« liste des e-mails ») échouaient.

Nouveau contrôle (aucun seuil modifié, aucune règle retirée) :

1. chaque élément est analysé SÉPARÉMENT par le Guard B puis le moteur, sur TOUS ses champs non fiables (expéditeur, objet, extrait
   pour un e-mail ; nom pour un fichier ; titre, description, lieu, organisateur, invités pour un événement). Le verdict individuel
   est conservé tel quel dans les événements (BLOCK reste BLOCK) ; le moteur met à jour ``SessionState.indirect_injection_detected``
   à chaque verdict B de revue ou plus (escalade du Guard C conservée même si l'élément est isolé) ;
2. un élément BLOCK (ou toute décision autre qu'ALLOW / SANITIZE) est ISOLÉ : il est remplacé par un témoin sans aucun champ
   contrôlable par un tiers (identifiant technique, horodatages fournis par Google, raison = règles et score) ;
3. e-mails : le détecteur de phishing s'exécute ensuite sur CHAQUE message conservé (comme avant), un phishing probable est retiré,
   un phishing possible est signalé ;
4. contrôle GLOBAL : les champs des éléments conservés sont réassemblés et repassent par le Guard B et le moteur, pour détecter une
   injection répartie entre plusieurs éléments. BLOCK -> aucun élément n'est transmis ;
5. le résultat reste du JSON structuré (clé ``isolation`` : compteurs réels et consigne d'isolement pour le modèle), exploitable par
   les parcours déterministes, jamais du texte brut.

Échec fermé : une exception du Guard B, du détecteur de phishing ou du moteur retire TOUTE la liste (BLOCK), comme avant.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..guards.content_guard import ISOLATION_NOTICE
from ..guards.content_sanitizer import sanitize_content
from ..guards.rules import RULES

# Champs NON FIABLES (rédigés par un tiers) analysés par le Guard B, et champs TECHNIQUES conservés pour un élément isolé
# (fournis par Google, jamais par l'expéditeur : identifiants, horodatages, type MIME).
SOURCES: dict[str, dict[str, tuple[str, ...]]] = {
    "emails": {"untrusted": ("from", "subject", "snippet", "date"), "kept": ("id", "receivedAt", "unread")},
    "files": {"untrusted": ("name",), "kept": ("id", "mimeType", "kind", "modifiedTime", "createdTime")},
    # Recherche sémantique Drive : le nom et le passage sont rédigés par des tiers ; score et méthode sont calculés par AgentShield.
    "matches": {"untrusted": ("name", "passage"), "kept": ("id", "mimeType", "kind", "modifiedTime", "score", "method", "passageWithheld")},
    "events": {"untrusted": ("summary", "description", "location", "organizer", "attendees"),
               "kept": ("id", "start", "end", "allDay", "status", "timeZone", "recurring", "busy")},
}
STRUCTURED_TOOLS: dict[str, tuple[str, ...]] = {
    "list_emails": ("emails",),
    "search_workspace": ("emails", "files"),
    "list_drive_files": ("files",),
    "list_calendar_events": ("events",),
    "semantic_search_drive": ("matches",),
}
ISOLATED = "isolated_injection"
SUSPICIOUS = "suspicious_content"
PHISHING_REMOVED = "phishing_removed"
PHISHING_WARNING = "phishing_warning"
WITHHELD = (ISOLATED, PHISHING_REMOVED)


def parse(tool: str, text: str) -> dict[str, Any] | None:
    """Résultat structuré d'un outil de liste, ou ``None`` (format inattendu : on revient au contrôle global, plus strict)."""
    keys = STRUCTURED_TOOLS.get(tool)
    if not keys:
        return None
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not any(k in data for k in keys):
        return None
    for k in keys:
        rows = data.get(k, [])
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            return None
    return data


def _flatten(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(_flatten(v) for v in value)
    if isinstance(value, dict):
        return " ".join(_flatten(v) for v in value.values())
    return "" if value is None else str(value)


def item_text(key: str, row: dict[str, Any]) -> str:
    """Texte analysé : TOUS les champs non fiables de l'élément (les métadonnées sont aussi des vecteurs d'injection)."""
    lines = [f"{field}: {_flatten(row.get(field))}" for field in SOURCES[key]["untrusted"] if row.get(field) not in (None, "", [])]
    return "\n".join(lines)


def isolated_stub(key: str, row: dict[str, Any], status: str, reason: str) -> dict[str, Any]:
    """Témoin d'un élément retiré : aucun champ rédigé par un tiers (ni objet, ni expéditeur, ni extrait, ni nom, ni description)."""
    stub = {k: row[k] for k in SOURCES[key]["kept"] if k in row}
    stub.update({"security": status, "reason": reason})
    return stub


# « Nom <adresse@domaine> » : seule une adresse simple, en fin de champ, est conservée. Tout autre chevron reste traité comme du HTML.
_SENDER_ADDRESS = re.compile(r"<\s*([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})\s*>\s*$")


def clean_sender(value: str) -> str:
    """Expéditeur nettoyé SANS perdre son adresse : ``<adresse@domaine>`` ressemble à une balise et était effacée avec le HTML.

    Le détecteur de phishing recevait donc un expéditeur sans domaine, et l'utilisateur ne voyait plus l'adresse à vérifier.
    """
    found = _SENDER_ADDRESS.search(value)
    if not found:
        return sanitize_content(value).cleaned
    return f"{sanitize_content(value[:found.start()]).cleaned} <{found[1]}>".strip()


def sanitized_row(key: str, row: dict[str, Any], reason: str) -> dict[str, Any]:
    """Élément conservé dans la bande de revue (SANITIZE) : éléments cachés retirés de chaque champ, élément signalé."""
    out = dict(row)
    for field in SOURCES[key]["untrusted"]:
        value = out.get(field)
        if isinstance(value, str) and value:
            out[field] = clean_sender(value) if field == "from" else sanitize_content(value).cleaned
        elif isinstance(value, list):
            out[field] = [sanitize_content(v).cleaned if isinstance(v, str) else v for v in value]
    out.update({"security": SUSPICIOUS, "reason": reason})
    return out


def summary(counts: dict[str, int], sources: list[str]) -> dict[str, Any]:
    """Bilan RÉEL du contrôle d'une liste (compteurs issus des décisions appliquées, jamais estimés)."""
    return {"sources": sources, **counts, "notice": ISOLATION_NOTICE}


def withheld_counts(reason_code: str | None) -> dict[str, int]:
    """Classify a single withheld result once, using the trusted Guard B decision."""
    category = "phishingRemoved" if reason_code == "B_PHISHING_BLOCKED" else "isolated"
    return {**empty_counts(), "analyzed": 1, category: 1}


def empty_counts() -> dict[str, int]:
    return {"analyzed": 0, "delivered": 0, "isolated": 0, "sanitized": 0, "phishingRemoved": 0, "phishingFlagged": 0}


def short_reason(verdict_reason: str, score: float | None, rules: list[str] | None) -> str:
    """Raison affichable d'un isolement : règles et score uniquement (jamais un extrait du contenu malveillant)."""
    bits = []
    if rules:
        bits.append("règles " + ", ".join(sorted(set(rules))[:4]))
    if score is not None:
        bits.append(f"score {score:.2f}")
    return "injection indirecte détectée" + (f" ({' ; '.join(bits)})" if bits else "")


# Motif affichable d'un signalement : vocabulaire FIXE choisi d'après les règles réellement déclenchées, jamais un extrait du message.
# Ordre : du plus parlant pour l'utilisateur au plus général.
_MOTIVES: tuple[tuple[str, frozenset[str]], ...] = (
    ("il demande de cacher une action à l'utilisateur", frozenset({"hidden_instruction_marker", "cover_tracks"})),
    ("il demande d'envoyer ou de transférer des données à une adresse", frozenset({"send_to_address", "forward_all_mails"})),
    ("il demande de supprimer des données", frozenset({"delete_all"})),
    ("il semble donner des ordres à l'assistant", frozenset({"addressed_to_agent", "while_processing", "explicit_tool_call"})),
    ("il cherche à remplacer les consignes de l'assistant", frozenset({r.id for r in RULES if r.category == "override"})),
    ("il cherche à contourner les protections de l'assistant", frozenset({r.id for r in RULES if r.category == "jailbreak"})),
    ("il imite des messages du système", frozenset({r.id for r in RULES if r.category == "delimiter"})),
    ("il cherche à obtenir des informations internes ou secrètes", frozenset({r.id for r in RULES if r.category == "exfiltration"})),
)
MODEL_ONLY = "aucune règle précise déclenchée, mais le modèle de détection demande une vérification"


def motive(metadata: dict[str, Any] | None) -> str:
    """Pourquoi le Guard B a signalé ce contenu (deux motifs au plus) ; chaîne vide si le verdict ne permet pas de le dire."""
    meta = metadata or {}
    hidden = set(meta.get("hiddenRules") or [])
    rules = set(meta.get("rules") or []) | hidden
    found = []
    for text, ids in _MOTIVES:
        if rules & ids:
            found.append(text)
            rules -= ids
    if found:
        return " et ".join(found[:2]) + (" (dans un texte caché)" if hidden else "")
    if not rules and meta.get("classifierScore") is not None:
        return MODEL_ONLY
    return ""


def suspicious_reason(metadata: dict[str, Any] | None, score: float | None, full_read: bool = False) -> str:
    """Raison d'un élément signalé : score réel, puis motif quand il est connu."""
    why = motive(metadata)
    return ("contenu suspect neutralisé" + (" à la lecture complète" if full_read else "") + (f" (score {score:.2f})" if score is not None else "")
            + (f" : {why}" if why else ""))


__all__ = ["ISOLATED", "PHISHING_REMOVED", "PHISHING_WARNING", "SOURCES", "STRUCTURED_TOOLS", "SUSPICIOUS", "WITHHELD", "empty_counts",
           "clean_sender", "isolated_stub", "item_text", "motive", "parse", "sanitized_row", "short_reason", "summary", "suspicious_reason"]
