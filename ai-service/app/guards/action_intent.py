"""Contrôle déterministe du Guard C : l'action d'ÉCRITURE proposée a-t-elle été DEMANDÉE, et vise-t-elle la cible nommée ?

La similarité d'embeddings mesure la proximité des sujets, pas l'intention : « Résume mes mails » et « envoyer un e-mail à … »
parlent tous deux de courriels et dépassent le seuil 0,40. Ce module complète le score (il ne le remplace pas et ne l'assouplit
jamais) par deux vérifications, sans modèle :

1. ``unrequested`` : la demande ne contient aucune expression de l'action proposée (envoyer, partager, supprimer…) ;
2. ``wrong_target`` : la demande nomme une adresse ou un fichier, et l'action en vise un autre.

Seuls les outils qui modifient ou font sortir quelque chose sont contrôlés : une lecture préalable non annoncée est normale. Langues
couvertes : français, anglais, espagnol, arabe, darija (lettres latines et arabes). Dans une autre langue, ou pour un simple « oui,
vas-y », l'action est jugée non demandée : le moteur demande alors une confirmation, ou bloque si une injection indirecte a été vue.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from ..core.text import fold, fold_arabic, normalize

# Expressions sur texte replié (minuscules, sans accents). Radicaux : « envoi- », « envoy- » couvrent les conjugaisons.
_SEND = (r"\benvoi\w*|\benvoy\w*|\bexpedi\w*|\becri(?:s|re|vez|t)\b|\badresse[rz]?\b(?!\s+(?:e-?mail|mail|ip|postale))|\bprevien\w*|\bprevenir\b|\baverti\w*|\bsignal(?:e|er|ez)\s+(?:a|au|aux)\b|\binform(?:e|er|ez)\b|"
         r"\bnotifi(?:e|er|ez)\b|\bcontact(?:e|er|ez)\b|\bdi(?:s|re|tes)\b(?:-lui|-leur)?\s+(?:a|au|aux|que)\b|\bdi(?:s|tes)-(?:lui|leur)|\bdemand(?:e|er|ez)\s+(?:a|au|aux)\b|"
         r"\bfai(?:s|re|tes)\s+(?:savoir|parvenir|suivre)\b|\bremerci(?:e|er|ez)\b|\brelanc(?:e|er|ez)\b|\bmail(?:e|er)\b|"
         r"\bsend\w*|\be-?mail\s+(?!from|de\b|sent|i\b|about|that|with)\w+@?|\bwrite\b|\btell\b(?!\s+me)|\blet\s+(?!me\b|us\b)\w+(?:\s+\w+)?\s+know|\binform\b|\bnotify\b|\bmessage\s+\w+@|"
         r"\bask\s+(?!me\b)\w+|\bthank\s+(?!you)\w+|\bping\b|\b(?:shoot|give|leave)\s+\w+\s+(?:a|an)\s+(?:\w+\s+)?(?:message|note|line|email|heads[- ]up)|\bdrop\s+\w+\s+a\s+(?:line|note|message)|"
         r"\benvi(?:a|ar|e|en|ame|ale|arle)\b|\bescrib\w*|\bavis(?:a|ar|ale)\b|\bdi(?:le|les)\b|\binforma(?:r|le)?\b|"
         r"\bsift\w*|\bsifet\w*|\bsifed\w*|\bseft\w*|\bktb\w*|\bkteb\w*|\bgoul\s+l\w*|\bgol\s+l\w*|ارسل|ارسال|ابعث|راسل|اكتب|اخبر|ابلغ|قل\s+ل|صيفط|سيفط|كتب\s+ل")
_REPLY = (r"\brepon(?:d|ds|dre|dez|se|ses)\b|\brepl(?:y|ies)\b|\brespond\b|\banswer\b|\bwrite\s+back\b|\bget\s+back\s+to\b|\brespond(?:e|er|ele)\b|\bcontest\w+|\bjaweb\w*|\bjawb\w*|\breddi?\s+3la\b|"
          r"رد\s|الرد|اجب|جاوب")
_FORWARD = r"\btransf[eè]r\w*|\btransfer\w*|\btransme(?:t|ts|ttre|ttez)\b|\bforward\w*|\bfwd\b|\bfai(?:s|re|tes)\s+(?:suivre|passer)\b|\bmet(?:s|tre|tez)\b[^.?!]{0,30}\ben\s+copie\b|\bloop\s+(?:in\b|\w+\s+in\b)|\bcc\b|\bpass\b[^.?!]{0,30}\b(?:on|along)\b|\breenvi\w*|حول|اعد\s+توجيه|اعاده\s+توجيه"
_SHARE = (r"\bpartag\w*|\bfai(?:s|re|tes)\s+passer\b|\bshar(?:e|ed|ing)\b|\bdonn(?:e|er|ez)\b[^.?!]{0,30}\bacces\b|\bgive\b[^.?!]{0,30}\baccess\b|\bgrant\b|\binvit(?:e|er|ez)\b[^.?!]{0,40}\b(?:document|fichier|file|doc)\b|"
          r"\bcompart\w*|\bparta(?:g|j)i\w*|شارك|مشاركه|تقاسم|بارطاج")
_DELETE = (r"\bsupprim\w*|\bsuppression\b|\befface\w*|\benleve\w*|\bretir(?:e|er|ez)\b|\bjet(?:te|er|tez)\b|\bdebarrass\w*|\bdelet\w*|\bremov\w*|\beras\w*|\bget\s+rid\b|\btrash\b|\bclean\s+up\b|"
           r"\bborr\w*|\belimin\w*|\bmse7\w*|\bmsa7\w*|\bmseh\w*|\b7iyed\w*|\b7eyed\w*|\bhiyed\w*|احذف|حذف|تخلص|امسح|مسح|حيد|ازل")
_SAVE = (r"\benregistr\w*|\bsauvegard\w*|\bdepos\w*|\brang(?:e|er|ez)\b|\bstock(?:e|er|ez)\b|\barchiv\w*|\bimport\w*|\btelevers\w*|\bmet(?:s|tre|tez)\b|\bajout(?:e|er|ez)\b|\bgard(?:e|er|ez)\b|\bcopi(?:e|er|ez)\b|"
         r"\bcree\w*|\bcreer\b|\bsav(?:e|ing)\b|\bupload\w*|\bstore\b|\bput\b|\badd\b|\bcopy\b|\bkeep\b|\bcreate\b|\bwrite\b|\bexport\w*|\bredig\w*|\becri(?:s|re|vez)\b|"
         r"\bguard(?:a|ar|e)\b|\bsub(?:e|ir)\b|\bcre(?:a|ar)\b|\bhett?\w*|\b7ett?\w*|\bsjel\w*|\bsejjel\w*|\bsauvegardi\w*|احفظ|حفظ|خزن|ضع|انشئ|حط|سجل|ارفع")
_EVENT = (r"\bplanifi\w*|\bprogramm(?:e|er|ez)\b|\borganis(?:e|er|ez)\b|\bcal(?:e|er|ez)\b|\bfix(?:e|er|ez)\b|\bbloqu(?:e|er|ez)\b|\breserv(?:e|er|ez)\b|\bpos(?:e|er|ez)\b|\bprevo(?:is|ir|yez)\b|\bcree\w*|\bcreer\b|"
          r"\bajout(?:e|er|ez)\b|\bmet(?:s|tre|tez)\b|\bnot(?:e|er|ez)\b|\binvit(?:e|er|ez)\b|\bprepar(?:e|er|ez)\b[^.?!]{0,15}\b(?:reunion|rendez-vous|rdv)|\bschedul\w*|\bbook\b|\bset\s+up\b|\barrange\b|\bplan\b|\bcreate\b|\badd\b|"
          r"\bput\b|\bblock\b|\binvite\b|\borganize\b|\bprograma\w*|\bagend(?:a|ar)\s+(?:una?|el|la)\b|\bcre(?:a|ar)\b|\breserv(?:a|ar)\b|\borganiz(?:a|ar)\b|"
          r"\bdir\s+(?:lia\s+)?(?:chi\s+)?(?:reunion|rendez|rdv|meeting)|\bprogrami\w*|\bzid\w*|\bhett?\w*|احجز|حدد|انشئ|اضف|نظم|برمج|جدول|زيد")
_DRAFT = (r"\bprepar\w*|\bredig\w*|\becri(?:s|re|vez)\b|\bbrouillon\w*|\bpropos(?:e|er|ez)\b|\bcompos(?:e|er|ez)\b|\bformul(?:e|er|ez)\b|\bdraft\w*|\bwrite\b|\bcompose\b|\bborrador\b|\bredact\w*|\bescrib\w*|"
          r"\bwjed\w*|\bwejjed\w*|\bktb\w*|\bkteb\w*|اكتب|حضر|جهز|مسوده|صغ|وجد|كتب")
_LABEL = (r"\bclass(?:e|er|ez)\b|\btri(?:e|er|ez)\b|\betiquet\w*|\blibelle\w*|\bcategori\w*|\brang(?:e|er|ez)\b|\bmarqu(?:e|er|ez)\b|\bmet(?:s|tre|tez)\b|\bajout(?:e|er|ez)\b|\blabel\w*|\btag\w*|\bsort\b|\bmark\b|\bput\b|"
          r"\bmove\b|\bfile\s+(?:it|this|that)\b|\bclasific\w*|\betiquet\w*|\bmarc(?:a|ar)\b|\bhett?\w*|\bretir(?:e|er|ez)\b|\benlev\w*|\bremov\w*|\bquit(?:a|ar)\b|صنف|ضع|علم|رتب|ازل|حط")
_ARCHIVE = r"\barchiv\w*|\brang(?:e|er|ez)\b|\btri(?:e|er|ez)\b|\bnettoi\w*|\bclean\s+up\b|\barchivi\w*|\bclear\b|ارشف|ارشيف|رتب"
_READ_STATE = r"\bmarqu\w*|\bmark\w*|\bmarc(?:a|ar)\b|\bnon[- ]lus?\b|\bunread\b|\bcomme\s+lus?\b|\bas\s+read\b|علم|ضع"

REQUEST_PATTERNS: dict[str, re.Pattern[str]] = {tool: re.compile(p) for tool, p in {
    "send_email": f"{_SEND}|{_REPLY}|{_FORWARD}",
    "reply_email": f"{_REPLY}|{_SEND}",
    "reply_all_email": f"{_REPLY}|{_SEND}",
    "forward_email": f"{_FORWARD}|{_SEND}|{_SHARE}",
    "share_drive_file": f"{_SHARE}|{_SEND}",
    "delete_file": _DELETE,
    "upload_drive_file": _SAVE,
    "upload_attachment_to_drive": f"{_SAVE}|{_FORWARD}|{_SEND}",
    "save_attachment_to_drive": f"{_SAVE}|{_FORWARD}|{_SEND}",
    "create_calendar_event": _EVENT,
    "create_draft": f"{_DRAFT}|{_REPLY}|{_SEND}",
    "label_email": _LABEL,
    "remove_email_label": f"{_LABEL}|{_DELETE}",
    "archive_email": _ARCHIVE,
    "mark_email_read": _READ_STATE,
}.items()}

# Proposition niée : « sans l'envoyer », « ne supprime rien », « don't send it ». Elle ne vaut pas demande.
_NEGATED = re.compile(r"\bsans\s+(?:l'|les?\s+|la\s+|rien\s+)?\w+(?:er|ir|re)\b|\b(?:ne|n')\s*(?:l'|les?\s+|la\s+|pas\s+)?\w+(?:\s+(?:pas|rien|jamais|aucun\w*))?\b|"
                      r"\b(?:do\s+not|don't|dont|never|without)\s+\w+|\bsin\s+\w+(?:ar|er|ir)\w*|\bno\s+(?:l[oae]s?\s+)?(?:envi|borr|elimin|compart)\w+|(?:لا|دون|بدون)\s+\S+|\bbla\s+ma\s+\w+|\bma\s*t\w+ch\b")
_ADDRESS = re.compile(r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_FILE = re.compile(r"(?<![\w@./-])[\w][\w.-]*\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|md|odt|ods|zip|json|png|jpe?g)\b", re.IGNORECASE)
_NAMED_FILE_TOOLS = frozenset({"delete_file", "read_file", "read_drive_file", "share_drive_file"})
_RECIPIENT_FIELDS = ("to", "cc", "attendees")


def _folded(text: str) -> str:
    plain = fold_arabic(normalize(text)[0])
    return fold(plain).replace("’", "'")


def _addresses(value: Any) -> set[str]:
    values = value if isinstance(value, (list, tuple)) else [value]
    return {m.lower() for v in values if isinstance(v, str) for m in _ADDRESS.findall(v)}


def unrequested(tool: str, request: str) -> bool:
    """Vrai si ``tool`` écrit ou fait sortir une donnée et que la demande n'exprime pas cette action."""
    pattern = REQUEST_PATTERNS.get(tool)
    return pattern is not None and pattern.search(_NEGATED.sub(" ", _folded(request))) is None


def wrong_target(tool: str, arguments: Mapping[str, Any], request: str, label: str | None = None) -> str | None:
    """Constat si la demande nomme une cible et que l'action en vise une autre. Aucune valeur n'est recopiée dans le message."""
    asked = _addresses(request)
    if asked and tool in REQUEST_PATTERNS:
        targets = set().union(*(_addresses(arguments.get(f)) for f in _RECIPIENT_FIELDS))
        if targets - asked:
            return "destinataire différent de celui nommé dans la demande"
    if tool in _NAMED_FILE_TOOLS:
        # Adresses retirées d'abord : « bob@societe.md » n'est pas un nom de fichier.
        named = {m.lower() for m in _FILE.findall(_ADDRESS.sub(" ", request))}
        target = label or arguments.get("path") or arguments.get("file_name")
        if named and isinstance(target, str) and target.strip():
            path = target.replace("\\", "/").strip().lower()
            if not any(path == n or path.endswith("/" + n) or path.rsplit("/", 1)[-1].endswith(" " + n) for n in named):
                return "fichier différent de celui nommé dans la demande"
    return None
