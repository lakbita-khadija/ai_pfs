"""Classification déterministe de l'intention d'une demande (campagne de tests : P0.1, P0.2, P0.4, P2).

Pourquoi : le modèle local (qwen2.5:7b) reçoit les 17 outils de l'espace de travail pour toute demande. Une simple question
(« Qu'est-ce qu'un RIB ? ») pouvait alors déclencher un appel ``send_email`` / ``create_draft`` (refusé faute de destinataire,
affiché comme une confirmation d'envoi), une demande d'analyse de phishing n'appelait aucun outil Gmail, et une demande de
lecture pouvait boucler sur ``list_emails``.

L'intention sert UNIQUEMENT à RESTREINDRE ce qui est proposé au modèle (jamais à élargir) :

* ``explain``  : question d'explication (définition, conseil, « pourquoi », « comment ») sans référence à l'espace de travail
                 -> aucun outil, réponse directe dans le chat, jamais de bloc de rédaction ;
* ``read``     : consultation de l'espace de travail (e-mails, Drive, agenda) -> outils de LECTURE seulement ;
* ``compose``  : rédaction / modification / traduction d'un contenu -> aucun outil d'écriture (le texte va dans un bloc de
                 rédaction ; l'utilisateur l'enverra lui-même via l'approbation) ; lecture permise si la demande cite un e-mail
                 ou un document de l'espace de travail ;
* ``action``   : action externe explicite (envoyer, transférer, partager, créer un brouillon / un événement, archiver…)
                 -> tous les outils ; chaque écriture reste suspendue jusqu'à l'approbation humaine (Guard C + moteur) ;
* ``general``  : autre demande -> comportement inchangé (tous les outils).

Les Guards et le moteur de décision restent appliqués à l'identique dans tous les cas : cette classification ne contourne,
n'assouplit ni ne remplace aucun contrôle. En cas de doute, ``general`` (comportement historique).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, replace

from .email_query import ALL, READ, UNREAD, EmailFilter, parse_filter
from .named_email import NamedEmail, named_document
from .named_email import parse as parse_named_email

READ_TOOLS = frozenset({
    "list_emails", "read_email", "search_workspace", "read_attachment", "list_drive_files", "read_drive_file", "list_calendar_events",
    "semantic_search_drive", "read_email_thread",
})
EMAIL_READ_TOOLS = frozenset({"list_emails", "read_email", "read_attachment", "search_workspace", "read_email_thread"})

NUMBERS = {
    "un": 1, "une": 1, "deux": 2, "trois": 3, "quatre": 4, "cinq": 5, "six": 6, "sept": 7, "huit": 8, "neuf": 9, "dix": 10,
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six_": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}
LANGUAGES = {
    "anglais": "en", "english": "en", "francais": "fr", "french": "fr", "espagnol": "es", "spanish": "es",
    "arabe": "ar", "arabic": "ar", "allemand": "de", "german": "de", "italien": "it", "italian": "it",
}


def fold(text: str) -> str:
    """Minuscules, sans accents, apostrophes typographiques normalisées : base de toutes les règles ci-dessous."""
    text = unicodedata.normalize("NFKD", text or "").replace("’", "'").replace("‘", "'")
    return "".join(c for c in text if not unicodedata.combining(c)).casefold()


# -- vocabulaire (forme repliée : sans accents, minuscules) -----------------------------------------------------------------
_EMAIL_WORDS = r"(?:e-?mails?|mails?|courriels?|messages?|boite(?: de reception| mail)?|inbox|gmail|non[- ]lus?|unread)"
_DRIVE_WORDS = r"(?:drive|documents?|fichiers?|files?|dossier|rapport|pdf|docx|tableur|presentation)"
_CAL_WORDS = (r"(?:agenda|calendrier|calendar|evenements?|events?|rendez-vous|rdv|meetings?|programme|planning|disponibilites?|availability|"
              r"creneaux libres?|free slots?|reunions?(?= (?:a venir|prevues?|de (?:la semaine|demain|ce|aujourd'hui)|aujourd'hui|demain|"
              r"lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche|cette semaine))|reunions? (?:a venir|prevues?|de (?:la semaine|demain|ce)))")
_MY = r"(?:mes|mon|ma|my|nos|notre|our|le dernier|la derniere|les derniers|les dernieres|dernier|derniere|derniers|dernieres|recents?|recentes?|latest|last|recent)"
WORKSPACE_REF = re.compile(
    rf"\b{_MY}\b[^.?!\n]{{0,40}}\b(?:{_EMAIL_WORDS}|{_DRIVE_WORDS}|{_CAL_WORDS})\b"
    rf"|\b(?:{_EMAIL_WORDS}|{_DRIVE_WORDS})\b[^.?!\n]{{0,25}}\b(?:non[- ]lus?|unread|recus?|received|recents?|du jour|d'aujourd'hui|(?:deja )?lu(?:e|s|es)?|read)\b"
    rf"|\b(?:dans|sur|from|in) (?:mon|ma|my) (?:drive|agenda|calendrier|calendar|boite|inbox|gmail)\b"
    rf"|\bgmail\b|\bgoogle drive\b|\bgoogle (?:agenda|calendar)\b"
    # Recherche explicite dans la boîte ou le Drive (« cherche les e-mails de Alice », « trouve le fichier rapport SOC »)
    rf"|\b(?:cherche|recherche|trouve|retrouve|search|find|look for)\b[^.?!\n]{{0,40}}\b(?:{_EMAIL_WORDS}|{_DRIVE_WORDS})\b"
    # Agenda sans possessif (« quels sont les rendez-vous de demain », « ai-je une réunion vendredi »)
    rf"|\b(?:ai-je|ai je|est-ce que j'ai|do i have|am i)\b[^.?!\n]{{0,30}}\b(?:reunions?|rendez-vous|rdv|meetings?|evenements?|events?|libre|free|disponible)\b"
    rf"|\b(?:disponibilites?|creneaux libres?|availability|free slots?)\b"
)
EMAIL_REF = re.compile(rf"\b{_EMAIL_WORDS}\b")
DRIVE_REF = re.compile(rf"\b{_DRIVE_WORDS}\b")
CAL_REF = re.compile(rf"\b{_CAL_WORDS}\b")

# Action externe EXPLICITE : verbe d'action à l'impératif (où qu'il soit dans la phrase, sauf employé comme nom : « le partage »,
# « j'ai partagé »), ou infinitif précédé d'une volonté (« je veux envoyer », « peux-tu transférer »). « Comment envoyer… ? » reste
# une question d'explication.
_IMPERATIVE = re.compile(
    r"\b(?:envoie|envoies|envoyez|expedie|expediez|transfere|transferez|partage|partagez|reponds|repondez|archive|archivez|"
    r"depose|deposez|televerse|enregistre|enregistrez|planifie|planifiez|programme|programmez|invite|invitez|"
    r"send|forward|share|reply|schedule|upload)\b"
)
_NOUN_CONTEXT = re.compile(r"(?:\b(?:le|la|l'|un|une|du|des|de|ce|cet|cette|mon|ma|son|sa|ton|ta|j'ai|tu as|il a|on a|ai|as|a|en|the|a|an|to)\s*)$")
_VOLITION_INFINITIVE = re.compile(
    r"\b(?:je (?:veux|voudrais|souhaite|dois)|j'aimerais|peux-tu|pourrais-tu|peux tu|pourrais tu|merci de|il faut|please|can you|could you|"
    r"i want to|i'd like to)\s+(?:\w+\s+){0,2}?(?:envoyer|expedier|transferer|partager|repondre|archiver|deposer|enregistrer|planifier|"
    r"programmer|inviter|send|forward|share|reply|archive|upload|schedule)\b"
)
_CREATE = re.compile(r"\b(?:cree|creer|creez|create)\b[^.?!\n]{0,20}\b(?:brouillon|draft|evenement|event|rendez-vous|reunion)\b"
                     # « Prépare / organise / planifie une réunion lundi à 10 h » : création d'événement (aperçu puis approbation),
                     # mais « prépare un compte rendu de réunion » reste une rédaction (le nom doit suivre directement l'article).
                     r"|\b(?:prepare|preparer|organise|organiser|planifie|planifier|programme|programmer|fixe|fixer|cale|caler|book|schedule|set up)\s+"
                     r"(?:une?|la|le|ma|mon|a|an|the)?\s*(?:reunion|rendez-vous|rdv|meeting|evenement|event|appel|call|point)\b"
                     r"|\b(?:ajoute|add)\b[^.?!\n]{0,30}\b(?:agenda|calendrier|calendar)\b"
                     r"|\b(?:supprime|supprimez|efface|effacez|delete|remove)\b[^.?!\n]{0,30}(?:\.[a-z0-9]{2,4}\b|\b(?:fichiers?|files?|documents?|dossiers?|evenements?|events?)\b)")


def _is_action(t: str) -> bool:
    if _VOLITION_INFINITIVE.search(t) or _CREATE.search(t):
        return True
    for m in _IMPERATIVE.finditer(t):
        if not _NOUN_CONTEXT.search(t[: m.start()]):
            return True
    return False


# Rédaction (y compris modification ou traduction d'un contenu existant).
COMPOSE = re.compile(
    r"(?:^|[.!?\n]\s*|\b(?:peux-tu|pourrais-tu|merci de|aide-moi a|can you|could you|please)\s+)"
    r"(?:redige|rediger|redigez|ecris|ecrire|ecrivez|write|draft|prepare|preparer|preparez|propose|proposer|compose|composer|"
    r"formule|formuler|reformule|reformuler|rephrase|rewrite|reecris|corrige|corriger|correct|ameliore|ameliorer|improve|"
    r"traduis|traduire|traduisez|translate|raccourcis|raccourcir|shorten|allonge|rallonge|developpe|simplifie|"
    r"modifie|modifier|modifiez|change|changer|remplace|remplacer|ajoute|ajouter|retire|retirer|supprime|enleve|"
    r"rends-le|rends-la|fais-en|mets-le|mets-la|transforme|adapte|adapter|resume|resumer|resumez|summarize|summarise)\b"
)
FOLLOW_UP = re.compile(
    r"-(?:le|la|les|lui)\b|\b(?:it|this|that)\b|\b(?:ce|cet|cette) (?:texte|message|mail|e-mail|brouillon|courriel|lettre|version|reponse|paragraphe)\b|"
    r"\b(?:le|la|l') ?(?:texte|message|mail|e-mail|email|brouillon|courriel|lettre|version|reponse|objet|corps|signature|date|heure|"
    r"destinataire|formule|introduction|conclusion|paragraphe|ton)\b"
)
# Nouveau contenu (« rédige UN e-mail ») : jamais une modification du brouillon précédent.
NEW_CONTENT = re.compile(r"\b(?:un|une|a|an|new|nouveau|nouvelle|another|autre)\s+(?:e-?mails?|mails?|courriels?|lettres?|letters?|messages?|"
                         r"comptes? rendus?|rapports?|reports?|resumes?|notes?|documents?|reponses?)\b")
# Question d'explication : forme interrogative ou verbe d'explication.
EXPLAIN = re.compile(
    r"^(?:qu'est-ce qu|qu'est ce qu|c'est quoi|quel(?:le)?s? (?:est|sont)|quelle difference|comment|pourquoi|que (?:signifie|veut dire|faire)|"
    r"a quoi sert|est-ce qu|est ce qu|peut-on|dois-je|faut-il|explique|expliquez|definis|definition|decris|"
    r"what|why|how|explain|define|describe|is it|should i|can i)\b"
    r"|\b(?:explique|explique-moi|expliquez|c'est quoi|qu'est-ce qu|que signifie|definition de|difference entre|"
    r"conseils?|bonnes pratiques|best practices?|what is|what are|explain)\b"
)
THEORY = re.compile(r"^(?:qu'est-ce qu|qu'est ce qu|c'est quoi|que signifie|a quoi sert|comment fonctionne|comment marche|explique|"
                    r"what is\b|what are\b|what's\b|how does\b|how do\b|explain|define|definis)")
PHISHING = re.compile(r"\b(?:phishing|hameconnage|hameconnages|frauduleux|frauduleuse|arnaques?|scam|suspects?|suspicious|malveillants?)\b")
# L'état lu / non lu n'est PLUS déduit d'un simple mot (« non lus » figure aussi dans « qu'ils soient lus ou non lus ») :
# voir ``email_query.read_state`` (ALL / READ / UNREAD sur la phrase entière).
LISTING = re.compile(r"\b(?:affiche|afficher|affichez|liste|lister|listez|montre|montrer|montrez|donne|donne-moi|quels sont|quelles sont|"
                     r"consulte|consulter|vois|voir|ouvre|cherche|recherche|trouve|retrouve|show|list|display|give me|find|search|look for|"
                     r"what are|which are)\b")
SUMMARY = re.compile(r"\b(?:resume|resumer|resumez|summari[sz]e|synthese|synthetise|contenu|content|que disent|de quoi parlent|analyse|analyser)\b")
COUNT = re.compile(r"\b(\d{1,2}|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|two|three|four|five|seven|eight|nine|ten)\s+(?:derni\w*\s+|last\s+|latest\s+|recent\w*\s+)?(?:e-?mails?|mails?|courriels?|messages?|emails?)")
COUNT_AFTER = re.compile(r"\b(?:derni\w*|last|latest)\s+(\d{1,2}|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|two|three|four|five)\b")
DOC_COUNT = re.compile(r"\b(\d{1,2}|deux|trois|quatre|cinq|six|sept|huit|neuf|dix|two|three|four|five|ten)\s+(?:derni\w*\s+|last\s+|latest\s+|recent\w*\s+)?"
                       r"(?:documents?|fichiers?|files?|docs?|rapports?|pdfs?)\b")
DOC_SEARCH = re.compile(r"\b(?:cherche|recherche|trouve|retrouve|search|find|look for)\s+(?:moi\s+)?(?:le|la|les|un|une|mon|ma|mes|the|a|my)?\s*"
                        r"(?:fichiers?|documents?|files?|docs?)\s+(?:nomme\w*\s+|intitule\w*\s+|appele\w*\s+|named\s+|called\s+)?"
                        r"(?:«\s*(?P<q>[^»]{1,80}?)\s*»|\"(?P<q2>[^\"]{1,80})\"|(?P<bare>[\w' .-]{2,80}?))\s*(?:dans\b|sur\b|in\b|on\b|[.?!]|$)")
DOC_KIND = {"pdf": "PDF", "word": "Word", "docx": "Word", "excel": "Excel", "xlsx": "Excel", "tableur": "Google Sheets",
            "google doc": "Google Docs", "google docs": "Google Docs", "sheets": "Google Sheets", "slides": "Google Slides", "presentation": "Google Slides"}
AVAILABILITY = re.compile(r"\b(?:disponibilites?|disponible|dispo|libre|creneaux? libres?|free slots?|availability|available|am i free)\b")
LATEST_DOC = re.compile(r"\b(?:dernier|derniere|plus recent|plus recente|latest|last|most recent)\b[^.?!\n]{0,30}\b(?:document|fichier|file|rapport|doc)\b"
                        r"|\b(?:document|fichier|file|rapport)\b[^.?!\n]{0,20}\b(?:le plus recent|la plus recente|most recent|latest)\b")
WORD_LIMIT = re.compile(r"\b(?:en |de |d'|limite[e]? a |maximum |max(?:imum)? |pas plus de |moins de |under |within |at most |no more than |up to )?"
                        r"(\d{1,4})\s*(?:mots|words)\b(?:\s*(?:maximum|max|au plus|maxi))?")
TRANSLATE = re.compile(r"\b(?:tradui[st]\w*|translate\w*|traduction|translation|version)\b[^.?!\n]{0,40}?\b(?:en|in|into|vers)\s+(anglais|english|francais|french|espagnol|spanish|arabe|arabic|allemand|german|italien|italian)\b"
                       r"|\b(?:en|in)\s+(anglais|english|francais|french|espagnol|spanish|arabe|arabic|allemand|german|italien|italian)\b")


@dataclass(frozen=True)
class Intent:
    kind: str  # explain | read | compose | action | general
    workspace: bool = False  # la demande cite l'espace de travail (e-mails, Drive, agenda)
    email: bool = False
    drive: bool = False
    calendar: bool = False
    phishing: bool = False
    read_state: str = ALL  # ALL | READ | UNREAD : état de lecture EXPLICITE demandé (email_query.read_state)
    email_filter: EmailFilter | None = None  # filtre Gmail structuré (expéditeur, objet, dates, état) : None hors e-mails
    listing: bool = False  # verbe d'affichage / de recherche (« affiche », « liste », « cherche ») : liste, pas résumé
    summary: bool = False
    count: int | None = None
    latest_document: bool = False
    doc_count: int | None = None  # « mes cinq derniers documents »
    doc_search: str | None = None  # « recherche le fichier rapport SOC » -> « rapport SOC »
    doc_kind: str | None = None  # « mon dernier document PDF » -> « PDF »
    doc_order: str = "modified"  # modified | created (« dernier document ajouté »)
    availability: bool = False  # « mes disponibilités demain », « suis-je libre vendredi »
    plural: bool = False  # plusieurs e-mails visés (« mes e-mails », « 3 derniers mails ») : parcours de synthèse
    follow_up: bool = False  # modification d'un contenu déjà rédigé (« traduis-le », « raccourcis-le »)
    word_limit: int | None = None
    target_language: str | None = None
    # Importer une pièce jointe du Workspace dans Drive (« enregistre le PDF joint dans mon Drive ») : parcours déterministe dédié,
    # jamais un résumé ni un bloc de rédaction (agent/attachment_upload.py).
    attachment_upload: bool = False
    # Courriel ou document EXISTANT désigné par son expéditeur, son sujet ou son nom (« résume le courriel de Marwa ») : il est cherché
    # puis lu avant toute réponse, jamais rédigé de mémoire (agent/named_email.py).
    named_email: NamedEmail | None = None
    named_document: str | None = None

    def allowed_tools(self, all_tools: frozenset[str] | set[str]) -> frozenset[str] | None:
        """Outils proposés au modèle ; ``None`` : aucun filtrage (comportement historique)."""
        if self.kind in {"action", "general"}:
            return None
        if self.kind == "explain":
            return frozenset()
        if self.kind == "read" or (self.kind == "compose" and self.workspace):
            return frozenset(t for t in all_tools if t in READ_TOOLS)
        return frozenset()  # compose sans référence à l'espace de travail : le texte va dans le bloc de rédaction

    @property
    def unread(self) -> bool:
        """Compatibilité : vrai SEULEMENT si l'utilisateur demande uniquement les non lus (jamais pour « lus ou non lus »)."""
        return self.read_state == UNREAD

    @property
    def gmail_query(self) -> str | None:
        return self.email_filter.gmail_query() if self.email_filter is not None else None

    @property
    def email_listing(self) -> bool:
        """« Affiche mes 5 derniers e-mails », « cherche les e-mails de Alice » : liste structurée et déterministe (aucun LLM)."""
        return (self.kind == "read" and self.email and not self.drive and not self.calendar and not self.summary and not self.phishing
                and (self.listing or self.count is not None or self.read_state != ALL or (self.email_filter is not None and self.email_filter.is_search)))

    @property
    def drafting(self) -> bool:
        """Vraie tâche de rédaction : seule situation où un bloc de rédaction est attendu (P2)."""
        return self.kind == "compose" or (self.kind == "action" and bool(self.word_limit or self.target_language))

    @property
    def email_digest(self) -> bool:
        """« Consulte mes N derniers e-mails (non lus) et résume-les » / « analyse mes e-mails (phishing) »."""
        return (self.kind == "read" and self.email and not self.drive and not self.calendar and (self.plural or self.unread or self.phishing)
                and (self.summary or self.phishing))

    @property
    def drive_latest(self) -> bool:
        return self.kind == "read" and self.drive and self.latest_document and not self.email and not self.calendar and self.doc_count in (None, 1)

    @property
    def drive_listing(self) -> bool:
        """« Affiche mes cinq derniers documents », « recherche le fichier rapport SOC » : liste structurée et déterministe."""
        return (self.kind == "read" and self.drive and not self.email and not self.calendar and not self.summary and not self.drive_latest
                and (self.listing or self.doc_count is not None or self.doc_search is not None))

    @property
    def calendar_listing(self) -> bool:
        """« Quels sont mes rendez-vous aujourd'hui ? », « mes disponibilités demain », « ai-je une réunion vendredi ? »."""
        return self.kind == "read" and self.calendar and not self.email and not self.drive


def _number(token: str | None) -> int | None:
    if not token:
        return None
    if token.isdigit():
        return int(token)
    return NUMBERS.get(token)


def classify(text: str) -> Intent:
    from .attachment_upload import strip_negations, wants_upload
    from .incoming_pdf import requested_count
    pdf_count = requested_count(text)
    if pdf_count is not None:
        return Intent("read", workspace=True, email=True, phishing=True, count=pdf_count or None)
    t = fold(text).strip()
    if not t:
        return Intent("general")
    if wants_upload(text):
        # « Je ne souhaite ni résumer ni analyser ce PDF ; importe-le dans Drive » : la négation exclut résumé et analyse.
        return Intent("action", workspace=True, drive=True, attachment_upload=True)
    # Propositions niées retirées avant toute règle (« ne pas résumer » n'est pas une demande de résumé).
    t = strip_negations(t).strip() or t
    workspace = bool(WORKSPACE_REF.search(t))
    # Question THÉORIQUE sur un service (« Qu'est-ce que Gmail ? », « Comment fonctionne Google Drive ? ») : aucune référence aux
    # données de l'utilisateur -> aucune consultation de l'espace de travail.
    if workspace and THEORY.match(t) and not re.search(rf"\b{_MY}\b|\b(?:ai-je|j'ai|do i|i have)\b", t):
        workspace = False
    email = bool(EMAIL_REF.search(t)) and workspace
    drive = bool(DRIVE_REF.search(t)) and workspace
    calendar = bool(CAL_REF.search(t)) and workspace
    phishing = bool(PHISHING.search(t))
    # « analyse mes e-mails pour détecter du phishing » : la référence aux e-mails suffit (le phishing porte sur la boîte).
    if phishing and EMAIL_REF.search(t) and not workspace and re.search(r"\b(?:mes|mon|ma|ma boite|my|recus?|derniers?)\b", t):
        workspace = email = True
    m = COUNT.search(t) or COUNT_AFTER.search(t)
    count = _number(m.group(1)) if m else None
    if count is not None:
        count = max(1, min(count, 10))
    limit = WORD_LIMIT.search(t)
    word_limit = int(limit.group(1)) if limit and 0 < int(limit.group(1)) <= 2000 else None
    lang = TRANSLATE.search(t)
    target = LANGUAGES.get(lang.group(1) or lang.group(2) or "") if lang else None
    if target is None and lang is None and re.search(r"\b(?:in english|en anglais)\b", t):
        target = "en"
    email_filter = parse_filter(text) if email else None
    doc_count = doc_search = doc_kind = None
    doc_order = "modified"
    if drive:
        dm = DOC_COUNT.search(t)
        doc_count = max(1, min(_number(dm.group(1)) or 5, 20)) if dm else None
        sm = DOC_SEARCH.search(t)
        if sm:
            # Terme recherché pris dans le texte d'origine (accents conservés), au même emplacement relatif quand c'est possible.
            value = (sm.group("q") or sm.group("q2") or sm.group("bare") or "").strip(" .'")
            original = re.search(re.escape(value).replace("e", "[eéèêë]"), text, re.IGNORECASE) if value else None
            doc_search = (original.group(0) if original else value)[:80] or None
            if doc_search and fold(doc_search) in {"pdf", "word", "excel", "le plus recent", "recent"}:
                doc_search = None
        if not doc_search and LATEST_DOC.search(t):
            from .mail_attachments import search_terms
            terms, _, _ = search_terms(text)
            if len(terms) > 1:
                doc_search = " ".join(terms)[:80]
        doc_kind = next((v for k, v in DOC_KIND.items() if re.search(rf"\b{k}\b", t)), None)
        if re.search(r"\b(?:ajoute|ajoutes|ajoutee|ajoutees|added|uploade\w*|uploaded|depose|deposes|deposee|cree|crees|created|nouveau|nouveaux)\b", t):
            doc_order = "created"
    common = dict(workspace=workspace, email=email, drive=drive, calendar=calendar, phishing=phishing,
                  plural=bool(re.search(r"\b(?:e-?mails|mails|courriels|messages|emails)\b", t)) or (count or 0) > 1,
                  read_state=email_filter.read_state if email_filter else ALL, email_filter=email_filter,
                  listing=bool(LISTING.search(t)), summary=bool(SUMMARY.search(t)), count=count,
                  latest_document=bool(LATEST_DOC.search(t)), word_limit=word_limit, target_language=target,
                  doc_count=doc_count, doc_search=doc_search, doc_kind=doc_kind, doc_order=doc_order,
                  availability=bool(calendar and AVAILABILITY.search(t)))
    from .agenda_reply import calendar_form_args, is_agenda_reply
    if is_agenda_reply(text) or calendar_form_args(text) is not None:
        return Intent("action", **common)
    if calendar and not email and not drive and re.match(r"^(?:affiche|liste|montre|consulte|verifie|show|list|check)\b", t) and not re.search(r"\b(?:ajoute|cree|supprime|annule|deplace|modifie|envoie|invite)\b", t):
        return Intent("read", **common)
    if _is_action(t) and not (calendar and not email and not drive and re.match(r"^(?:affiche|liste|montre|consulte|verifie|show|list|check)\b", t) and not re.search(r"\b(?:ajoute|cree|supprime|annule|deplace|modifie|envoie|invite)\b", t)):
        return Intent("action", **common)
    target = parse_named_email(text)
    if target is not None:
        common |= dict(workspace=True, email=True, drive=False, calendar=False, plural=target.plural, read_state=target.filter.read_state)
        common["email_filter"] = replace(target.filter, sender=target.sender, terms=tuple(target.topic_words[:5]))
        if target.plural:  # « résume les courriels de Marwa » : parcours de synthèse existant, avec le filtre de la demande
            return Intent("compose" if target.kind == "reply" else "read", **common)
        # Répondre à un courriel précis : il est lu d'abord, puis la réponse est rédigée à partir de son contenu réel.
        return Intent("compose" if target.kind == "reply" else "read", named_email=target, **common)
    document = named_document(text) if not (workspace and (email or calendar)) and not common["latest_document"] else None
    if document is not None:
        common |= dict(workspace=True, drive=True, email=False, calendar=False)
        return Intent("read", named_document=document, **common)
    compose = bool(COMPOSE.search(t)) or bool(target and re.search(r"\b(?:tradui|translat)", t))
    if compose:
        # « Résume mes 3 derniers e-mails » est une LECTURE (le résultat est affiché dans le chat), pas une rédaction.
        reading_summary = workspace and re.match(r"^(?:peux-tu |pourrais-tu |merci de )?(?:resume|resumer|resumez|summari[sz]e|analyse|analyser)\b", t)
        if reading_summary:
            return Intent("read", **common)
        inline = re.search(r":\s*\S.{40,}", t, re.DOTALL)  # texte fourni dans la demande : ce n'est pas une modification
        follow = bool(FOLLOW_UP.search(t)) and not workspace and not NEW_CONTENT.search(t) and not inline
        return Intent("compose", follow_up=follow, **common)
    if workspace:
        return Intent("read", **common)
    if EXPLAIN.search(t) or t.endswith("?"):
        return Intent("explain", **common)
    return Intent("general", **common)


__all__ = ["ALL", "EMAIL_READ_TOOLS", "READ", "READ_TOOLS", "UNREAD", "Intent", "classify", "fold"]
