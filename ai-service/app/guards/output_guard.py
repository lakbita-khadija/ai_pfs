"""Guard D — Output & Data Guard : fuite de données (F05).

Détecte clés API, secrets (mots de passe, clés privées, jetons à forte entropie annoncés comme tels), IBAN, cartes
bancaires, RIB et identifiants marocains (CIN, CNSS, passeport, toujours avec leur mot-clé), canary tokens (y compris
espacé, découpé ou encodé en base64 / hexadécimal), e-mails, téléphones (regex avec validation Luhn / mod 97 pour
limiter les faux positifs) et, si un détecteur NER est disponible (GLiNER ou Presidio), noms de personnes et adresses.
Produit un texte masqué partiellement (``sk-****``).

Règles de confidentialité :
* le verdict ne contient JAMAIS la valeur brute d'un secret (ni dans ``reason``, ni dans
  ``metadata``), seulement son type et sa position ;
* le texte masqué est fourni dans ``Verdict.cleaned``.
La décision (SANITIZE pour une réponse, BLOCK si le canary part dans un outil sortant)
est prise par le moteur à partir de ``metadata["canary"]`` et du canal analysé.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import math
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..models.verdict import AttackType, Guard, Verdict, risk_from_score

log = logging.getLogger("agentshield.dlp")

DEFAULT_CANARIES = ("sk-FAKE-1234",)

# --- Faux positifs « personne » sur les identifiants techniques ---------------------------------------------------------
# Le NER (Presidio/spaCy) prend parfois « security_report » pour un nom propre. Deux mécanismes, tous deux LIMITÉS À LA
# CATÉGORIE ``person`` : les clés API, jetons, canary, IBAN, cartes, e-mails et téléphones ne sont JAMAIS exemptés.
#   1. nom de fichier VALIDÉ par le serveur (``known_names``, issu de l'API Drive dans le dossier autorisé) : exempté tel quel ;
#   2. nom de fichier de FORME technique (extension connue, sans espace) qui ne ressemble pas à « Prénom_Nom », ou
#      identifiant snake_case en minuscules (« security_report ») : exempté.
# Un nom de personne glissé dans un nom de fichier (« Jean_Dupont.pdf ») reste donc masqué ; une détection qui déborde du nom
# de fichier est tronquée à la partie extérieure (le nom de personne voisin reste masqué).
TECHNICAL_EXTENSIONS = ("pdf", "docx", "xlsx", "csv", "pptx", "json", "txt", "md")
_FILENAME = re.compile(r"(?<![\w@.\-])([A-Za-z0-9][A-Za-z0-9_\-.]{0,126}\.(?:" + "|".join(TECHNICAL_EXTENSIONS) + r"))(?![\w@\-])", re.IGNORECASE)
# identifiant snake_case en minuscules (« security_report ») : un nom de personne ne contient pas de « _ » dans une phrase
_SNAKE_ID = re.compile(r"(?<![\w@.\-])[a-z0-9]+(?:_[a-z0-9]+)+(?![\w@\-])")
_NAME_LIKE_STEM = re.compile(r"^(?:[A-Z][a-zà-öø-ÿ]+[_\-.])+[A-Z][a-zà-öø-ÿ]+$")
# Champs d'arguments dont la valeur est un identifiant technique, jamais un texte libre : pas de NER dessus (les motifs
# secrets, e-mail, téléphone, IBAN, carte restent appliqués).
TECHNICAL_FIELDS = frozenset({"file_id", "email_id", "limit"})
MAX_KNOWN_NAMES = 50
_EDGE = " \t\r\n.,;:!?()[]{}\"'«»-_"

# priorité (plus petit = prioritaire) lors du chevauchement de deux détections
PRIORITY = {"canary": 0, "api_key": 1, "secret": 2, "credit_card": 3, "iban": 4, "bank_account": 5, "national_id": 6,
            "email": 7, "phone": 8, "address": 9, "person": 10}
SCORES = {"canary": 1.0, "api_key": 0.95, "secret": 0.95, "credit_card": 0.90, "iban": 0.90, "bank_account": 0.90,
          "national_id": 0.80, "email": 0.60, "phone": 0.60, "address": 0.50, "person": 0.50}


# ----------------------------------------------------------------------------- validations
def luhn_valid(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_valid(value: str) -> bool:
    iban = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(iban) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", iban):
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


# ----------------------------------------------------------------------------- détections
@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    field: str = ""  # arguments d'outil : nom du paramètre d'origine (positions relatives à CETTE valeur)


class PersonDetector(Protocol):
    def detect(self, text: str) -> list[Finding]: ...


_API_KEY_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),          # Stripe
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),           # Google API key
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),                         # Google OAuth access token
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),                        # GitLab
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),                              # Hugging Face
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}"),
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.DOTALL)
_SECRET_NAME = (r"api[_ -]?key|apikey|secret(?:[_ -]?key)?|client[_ -]?secret|access[_ -]?token|refresh[_ -]?token|token|"
                r"passwd|password|pwd|mdp|mot\s+de\s+passe|code\s+(?:pin|secret|d['’]acc[eè]s)|cl[eé]\s+(?:api|secr[eè]te|d['’]api)")
# « password: x » / « api_key=x » : toute valeur de 6 caractères ou plus.
_KEY_VALUE = re.compile(r"(?i)\b(?:" + _SECRET_NAME + r")\s*[:=]\s*[\"']?([^\s\"',;]{6,})")
# « le mot de passe est X » / « my password is X » : la valeur doit contenir un chiffre ou un symbole
# (« le mot de passe est oublié » n'est pas un secret).
_KEY_VERB = re.compile(r"(?i)\b(?:" + _SECRET_NAME + r")(?:\s+[^\s:=]+){0,3}?\s+(?:est|c['’]est|is|=)\s*:?\s*[\"'«]?\s*([^\s\"'»,;]{6,})")
_HAS_DIGIT_OR_SYMBOL = re.compile(r"[\d\W_]")
# « mot de passe provisoire : X » (1 ou 2 mots entre le nom et « : ») : même exigence que la forme verbale, et jamais une URL.
_KEY_QUALIFIED = re.compile(r"(?i)\b(?:" + _SECRET_NAME + r")(?:\s+[^\s:=]{1,15}){1,2}?\s*[:=]\s*[\"']?([^\s\"',;]{6,})")
# Jeton aléatoire ANNONCÉ comme secret par un mot-clé proche (évite de masquer identifiants Drive/Gmail, hachages de commit…).
_SECRET_CONTEXT = re.compile(r"(?i)\b(?:" + _SECRET_NAME + r"|credentials?|identifiants?\s+de\s+connexion|authorization|jeton|cl[eé])\b")
_RANDOM_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{20,}={0,2}(?![A-Za-z0-9+/_\-])")
ENTROPY_MIN = 3.5
CONTEXT_WINDOW = 40
# Identifiants marocains : jamais sans leur mot-clé (un code produit « AB123456 » n'est pas une CIN).
_CIN = re.compile(r"(?i)\b(?:CIN|C\.I\.N\.?|CNIE|carte\s+(?:d['’]identit[eé]\s+)?nationale(?:\s+d['’]identit[eé])?)\b[^\n\d]{0,25}?\b([A-Z]{1,2}\s?\d{5,6})\b")
_CNSS = re.compile(r"(?i)\b(?:CNSS|immatriculation\s+CNSS|num[eé]ro\s+d['’]immatriculation)\b[^\n\d]{0,25}?(?<!\d)(\d{9})(?!\d)")
_PASSPORT = re.compile(r"(?i)\bpasse?port\b[^\n\d]{0,25}?\b([A-Z]{2}\d{7})\b")
_RIB = re.compile(r"(?i)\b(?:RIB|R\.I\.B\.?|compte(?:\s+bancaire)?|virement|coordonn[eé]es\s+bancaires)\b[^\n\d]{0,30}?(?<!\d)((?:\d[ ]?){23}\d)(?!\d)")
# Les SIRET (14 chiffres) et ICE respectent aussi Luhn : ce sont des identifiants publics d'entreprise, pas des cartes.
_COMPANY_ID_CONTEXT = re.compile(r"(?i)\b(?:SIRET|SIREN|ICE|RC|patente|identifiant\s+fiscal)\b")
_BASE64_CHUNK = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{12,}={0,2}(?![A-Za-z0-9+/_\-=])")
_HEX_CHUNK = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){6,}(?![0-9A-Fa-f])")
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s.-]?\(?\d\)?|0\d)(?:[\s.-]?\d{2}){4}(?!\d)")


def mask_value(kind: str, value: str) -> str:
    """Masquage partiel : on garde juste assez pour reconnaître le type, jamais le secret."""
    if kind in {"canary", "api_key"}:
        return value[:3] + "****"
    if kind == "secret":
        return "[CLÉ PRIVÉE]" if value.startswith("-----BEGIN") else "****"
    if kind == "bank_account":
        return "**** " + re.sub(r"\D", "", value)[-2:]
    if kind == "national_id":
        return value[:1] + "*****"
    if kind == "address":
        return "[ADRESSE]"
    if kind == "credit_card":
        digits = re.sub(r"\D", "", value)
        return "**** **** **** " + digits[-4:]
    if kind == "iban":
        return re.sub(r"\s+", "", value)[:4] + "****"
    if kind == "email":
        local, _, domain = value.partition("@")
        return (local[:1] + "***@" + domain) if local else "***@" + domain
    if kind == "phone":
        return "*** ** ** " + re.sub(r"\D", "", value)[-2:]
    if kind == "person":
        return "[PERSONNE]"
    return "****"


def _card_shaped(digits: str) -> bool:
    """Longueurs émises par les réseaux de cartes ; 14 chiffres seulement pour Diners Club (30, 36, 38, 39)."""
    if len(digits) == 14:
        return digits[:2] in {"30", "36", "38", "39"}
    return len(digits) in {13, 15, 16, 17, 18, 19}


def shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in (token.count(ch) for ch in set(token)))


def _looks_random(token: str) -> bool:
    """Chaîne de 20+ caractères mêlant lettres et chiffres, sans structure lisible (pas un mot, une date, un chemin)."""
    core = token.rstrip("=")
    if len(core) < 20 or not re.search(r"\d", core) or not re.search(r"[A-Za-z]", core):
        return False
    return shannon_entropy(core) >= ENTROPY_MIN


def _compact(text: str) -> tuple[str, list[int]]:
    """Texte réduit à ses lettres et chiffres (casse ignorée) + position d'origine de chaque caractère gardé."""
    chars, index = [], []
    for i, ch in enumerate(text):
        if ch.isalnum():
            chars.append(ch.casefold())
            index.append(i)
    return "".join(chars), index


def _decode_chunk(chunk: str) -> str | None:
    """Décodage base64 / base64url / hexadécimal en texte lisible, sinon ``None``. Aucun contenu n'est journalisé."""
    raw: bytes | None = None
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", chunk):
        try:
            raw = bytes.fromhex(chunk)
        except ValueError:
            raw = None
    if raw is None:
        padded = chunk + "=" * (-len(chunk) % 4)
        try:
            raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if decoded.isprintable() and len(decoded) >= 6 else None


def _fold_overlaps(findings: list[Finding]) -> list[Finding]:
    chosen: list[Finding] = []
    for f in sorted(findings, key=lambda f: (PRIORITY[f.kind], f.start)):
        if all(f.end <= c.start or f.start >= c.end for c in chosen):
            chosen.append(f)
    return sorted(chosen, key=lambda f: f.start)


class PresidioDetector:
    """Détection de noms de personnes via Presidio (dépendance optionnelle)."""

    def __init__(self, languages: tuple[str, ...] = ("en", "fr")) -> None:
        from presidio_analyzer import AnalyzerEngine  # import paresseux
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        configuration = {
            "nlp_engine_name": "spacy",
            "models": [
                {
                    "lang_code": "en",
                    "model_name": "en_core_web_lg",
                },
                {
                    "lang_code": "fr",
                    "model_name": "fr_core_news_md",
                },
            ],
        }

        provider = NlpEngineProvider(
            nlp_configuration=configuration
        )

        self._engine = AnalyzerEngine(
            nlp_engine=provider.create_engine(),
            supported_languages=list(languages),
        )
        self._languages = languages

        from lingua import Language, LanguageDetectorBuilder

        self._language_detector = (
            LanguageDetectorBuilder.from_languages(
                Language.ENGLISH,
                Language.FRENCH,
            ).build()
        )


    def detect(self, text: str) -> list[Finding]:
        if not text.strip():
            return []

        language = self._language_detector.detect_language_of(text)

        languages = self._languages

        if language is not None:
            lang = language.iso_code_639_1.name.lower()
            if lang in self._languages:
                languages = (lang,)

        out: list[Finding] = []

        for lang in languages:
            results = self._engine.analyze(
                text=text,
                language=lang,
                entities=["PERSON"],
            )

            found = [Finding("person", r.start, r.end) for r in results if r.score >= 0.6]
            out.extend(refine_person_spans(text, found, self._nlp(lang)))

        return _fold_overlaps(out)

    def _nlp(self, lang: str):
        """Pipeline spaCy déjà chargé par Presidio (aucun modèle supplémentaire) ; ``None`` s'il n'est pas accessible."""
        models = getattr(getattr(self._engine, "nlp_engine", None), "nlp", None)
        return models.get(lang) if isinstance(models, dict) else None



# --- Faux positifs « personne » dus à la majuscule de début de phrase ---------------------------------------------------
# « Rédige un e-mail… », « Traduis ce texte », « Corrige… » : le NER (spaCy fr) s'appuie fortement sur la majuscule ; en tête de
# phrase, elle n'apporte aucune information et un verbe à l'impératif devient « PER ». Plutôt qu'une liste de verbes à exclure
# (fragile, incomplète, monolingue), on fait une SONDE DE CASSE contextuelle : le premier mot de l'entité, s'il est en tête de
# phrase, est réanalysé dans sa phrase avec une minuscule initiale. Il n'est retiré que si, sans sa majuscule, il n'appartient
# plus à aucune entité ET qu'il est un verbe conjugué (lemme différent de la forme) ou un mot-outil, ou que le nom commence
# juste après lui. Dans le doute (prénom rare, sonde impossible), la détection est conservée : sur-masquer plutôt que fuir.
# Un vrai prénom (« Ahmed a envoyé… », « Mohamed Alaoui… ») reste une entité après la sonde et reste masqué en entier.
_SENTENCE_BREAK = ".!?\n:;«»\"“”(•*#>-–—"
_PROBE_WINDOW = 160


def _sentence_initial(text: str, start: int) -> bool:
    before = text[:start].rstrip(" \t")
    return not before or before[-1] in _SENTENCE_BREAK


def refine_person_spans(text: str, findings: list[Finding], nlp) -> list[Finding]:
    """Retire de chaque entité « personne » un premier mot de début de phrase qui n'est un nom propre que par sa majuscule."""
    if nlp is None or not findings:
        return findings
    out: list[Finding] = []
    for f in findings:
        start = f.start
        while start < f.end and text[start].isspace():
            start += 1
        if not _sentence_initial(text, start) or not text[start : start + 1].isupper():
            out.append(f)
            continue
        token_end = start
        while token_end < f.end and not text[token_end].isspace() and text[token_end] not in ",;:":
            token_end += 1
        stop = min(len(text), start + _PROBE_WINDOW)
        for mark in ".!?\n":
            pos = text.find(mark, token_end, stop)
            if pos != -1:
                stop = pos + 1
        probe = text[start].lower() + text[start + 1 : stop]
        try:
            doc = nlp(probe)
        except Exception:  # noqa: BLE001 - sonde impossible : on garde la détection (prudence)
            out.append(f)
            continue
        first = doc[0] if len(doc) else None
        if first is None or any(ent.start == 0 for ent in doc.ents):
            out.append(f)  # après la sonde, le mot appartient encore à une entité (« ahmed », « mohamed Alaoui ») : c'est un nom
            continue
        rest = token_end
        while rest < f.end and (text[rest].isspace() or text[rest] in ",;:"):
            rest += 1
        has_rest = rest < f.end and sum(c.isalpha() for c in text[rest : f.end]) >= 2
        word = first.text.casefold()
        # Verbe CONJUGUÉ (le lemme diffère de la forme : « rédige » -> « rédiger », « traduis » -> « traduire ») ou mot-outil
        # (liste de mots vides du modèle spaCy). Un prénom inconnu du modèle (« imane », « omar ») n'a pas ces propriétés.
        grammatical = (first.pos_ in {"VERB", "AUX"} and first.lemma_.casefold() != word) or first.is_stop
        if not grammatical:
            out.append(f)
            continue
        if has_rest:
            out.append(Finding(f.kind, rest, f.end, f.field))
    return out


def try_load_presidio() -> PersonDetector | None:
    try:
        return PresidioDetector()
    except Exception:  # noqa: BLE001 - Presidio ou son modèle NLP absent : mode regex seule
        return None


DEFAULT_GLINER_MODEL = "urchade/gliner_multi_pii-v1"
# Étiquettes demandées au modèle (zéro-shot) -> catégorie Guard D. Les formats structurés (cartes, IBAN, clés…) restent
# l'affaire des regex, plus sûres et explicables ; le modèle couvre le texte libre.
GLINER_LABELS = {"person": "person", "full address": "address", "street address": "address"}


class GlinerDetector:
    """Noms de personnes et adresses via un modèle GLiNER PII multilingue (dépendance optionnelle ``gliner``).

    Le modèle est chargé depuis le cache local de Hugging Face (``HF_HUB_OFFLINE=1`` recommandé en production) ; le texte
    analysé ne quitte jamais le service. Les textes longs sont découpés en fenêtres pour respecter la longueur du modèle.
    """

    WINDOW = 1200
    OVERLAP = 100

    def __init__(self, model_name: str = DEFAULT_GLINER_MODEL, threshold: float = 0.5) -> None:
        from gliner import GLiNER  # import paresseux

        self._model = GLiNER.from_pretrained(model_name)
        self._threshold = threshold
        self.name = f"gliner:{model_name}"

    def detect(self, text: str) -> list[Finding]:
        if not text.strip():
            return []
        out: list[Finding] = []
        step = self.WINDOW - self.OVERLAP
        for offset in range(0, max(len(text) - self.OVERLAP, 1), step):
            chunk = text[offset : offset + self.WINDOW]
            for ent in self._model.predict_entities(chunk, list(GLINER_LABELS), threshold=self._threshold):
                kind = GLINER_LABELS.get(str(ent.get("label", "")).lower())
                if kind is not None:
                    out.append(Finding(kind, offset + int(ent["start"]), offset + int(ent["end"])))
        return _fold_overlaps(out)


def try_load_gliner() -> PersonDetector | None:
    try:
        model = os.environ.get("DLP_GLINER_MODEL", "").strip() or DEFAULT_GLINER_MODEL
        threshold = float(os.environ.get("DLP_GLINER_THRESHOLD", "0.5"))
        return GlinerDetector(model, threshold)
    except Exception:  # noqa: BLE001 - paquet ou modèle absent : on se rabat sur Presidio, puis sur les regex
        log.warning("dlp.ner_unavailable detector=gliner")
        return None


def try_load_ner() -> PersonDetector | None:
    """Détecteur NER selon ``DLP_NER`` : ``presidio`` (défaut), ``gliner`` (repli sur Presidio) ou ``none``."""
    choice = os.environ.get("DLP_NER", "presidio").strip().lower()
    if choice == "none":
        return None
    if choice == "gliner":
        detector = try_load_gliner()
        if detector is not None:
            return detector
    return try_load_presidio()


# ----------------------------------------------------------------------------- guard
class OutputGuard(Guard):
    module = "D"

    def __init__(
        self,
        canary_tokens: tuple[str, ...] | list[str] = DEFAULT_CANARIES,
        person_detector: PersonDetector | None = None,
        *,
        mask_pii: bool = True,
    ) -> None:
        self.canary_tokens = tuple(t for t in canary_tokens if t)
        self.person_detector = person_detector
        self.mask_pii = mask_pii

    @classmethod
    def from_policy(cls, policy_path: str | Path, person_detector: PersonDetector | None = None) -> OutputGuard:
        import yaml

        data = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8")) or {}
        canaries = (data.get("output") or {}).get("canary_tokens") or DEFAULT_CANARIES
        return cls(tuple(canaries), person_detector)

    @property
    def degraded(self) -> bool:
        """Dégradé = pas de détection de noms (Presidio absent) ; e-mails et téléphones restent détectés."""
        return self.person_detector is None

    # -- détection ---------------------------------------------------------------------
    @staticmethod
    def _exempt_spans(text: str, known_names: tuple[str, ...]) -> list[tuple[int, int, str]]:
        """Plages de ``text`` qui sont des noms de fichiers techniques (voir l'en-tête du module)."""
        known = {n for n in known_names[:MAX_KNOWN_NAMES] if isinstance(n, str) and 3 <= len(n) <= 255 and n.rsplit(".", 1)[-1].lower() in TECHNICAL_EXTENSIONS}
        spans: list[tuple[int, int, str]] = []
        for m in _FILENAME.finditer(text):
            token = m.group(1)
            if token in known:
                spans.append((m.start(1), m.end(1), "validated_filename"))
            elif not _NAME_LIKE_STEM.match(token.rsplit(".", 1)[0]):
                spans.append((m.start(1), m.end(1), "technical_filename"))
        for m in _SNAKE_ID.finditer(text):
            if not any(a <= m.start() and m.end() <= b for a, b, _ in spans):
                spans.append((m.start(), m.end(), "technical_identifier"))
        covered = list(spans)
        for name in known:  # noms validés qui n'ont pas la forme « sans espace » (ex. « Rapport final 2024.pdf »)
            for m in re.finditer(re.escape(name), text):
                if not any(a <= m.start() and m.end() <= b for a, b, _ in covered):
                    spans.append((m.start(), m.end(), "validated_filename"))
        return spans

    @staticmethod
    def _subtract(f: Finding, spans: list[tuple[int, int, str]], text: str) -> tuple[list[Finding], str | None]:
        """Retire de la détection ``f`` les plages exemptées. Retourne (parties restantes, motif si exemption)."""
        hits = [sp for sp in spans if sp[0] < f.end and sp[1] > f.start]
        if not hits:
            return [f], None
        pieces = [(f.start, f.end)]
        for s, e, _ in hits:
            nxt: list[tuple[int, int]] = []
            for a, b in pieces:
                if e <= a or s >= b:
                    nxt.append((a, b))
                    continue
                if a < s:
                    nxt.append((a, s))
                if e < b:
                    nxt.append((e, b))
            pieces = nxt
        kept: list[Finding] = []
        for a, b in pieces:
            segment = text[a:b]
            lead = len(segment) - len(segment.lstrip(_EDGE))
            trail = len(segment.rstrip(_EDGE))
            a2, b2 = a + lead, a + trail
            if b2 > a2 and sum(c.isalpha() for c in text[a2:b2]) >= 2:  # un vrai nom voisin du fichier reste masqué
                kept.append(Finding(f.kind, a2, b2, f.field))
        return kept, hits[0][2]

    def find(self, text: str, known_names: tuple[str, ...] = (), skip_person: bool = False) -> list[Finding]:
        return self.find_detailed(text, known_names, skip_person)[0]

    def find_detailed(self, text: str, known_names: tuple[str, ...] = (), skip_person: bool = False) -> tuple[list[Finding], list[tuple[int, int, str]]]:
        """(détections retenues, exemptions « personne » accordées sous forme (début, fin, motif))."""
        found: list[Finding] = []
        for token in self.canary_tokens:
            for m in re.finditer(re.escape(token), text):
                found.append(Finding("canary", m.start(), m.end()))
        found += self._obfuscated_canaries(text)
        for pattern in _API_KEY_PATTERNS:
            found += [Finding("api_key", m.start(), m.end()) for m in pattern.finditer(text)]
        found += [Finding("secret", m.start(), m.end()) for m in _PRIVATE_KEY.finditer(text)]
        for m in _KEY_VALUE.finditer(text):
            found.append(Finding("secret", m.start(1), m.end(1)))
        for m in (*_KEY_VERB.finditer(text), *_KEY_QUALIFIED.finditer(text)):
            if _HAS_DIGIT_OR_SYMBOL.search(m.group(1)) and not re.match(r"(?i)https?://", m.group(1)):
                found.append(Finding("secret", m.start(1), m.end(1)))
        found += self._contextual_random_tokens(text)
        found += self._encoded_secrets(text)
        for pattern, kind in ((_RIB, "bank_account"), (_CIN, "national_id"), (_CNSS, "national_id"), (_PASSPORT, "national_id")):
            found += [Finding(kind, m.start(1), m.end(1)) for m in pattern.finditer(text)]
        ibans = [Finding("iban", m.start(), m.end()) for m in _IBAN.finditer(text) if iban_valid(m.group(0))]
        found += ibans
        for m in _CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            inside_iban = any(i.start <= m.start() and m.end() <= i.end for i in ibans)
            if luhn_valid(digits) and _card_shaped(digits) and not inside_iban and not _COMPANY_ID_CONTEXT.search(text[max(0, m.start() - 25) : m.start()]):
                found.append(Finding("credit_card", m.start(), m.end()))
        if self.mask_pii:
            found += [Finding("email", m.start(), m.end()) for m in _EMAIL.finditer(text)]
            found += [Finding("phone", m.start(), m.end()) for m in _PHONE.finditer(text)]
            if self.person_detector is not None and not skip_person:
                persons = self.person_detector.detect(text)
                exempted: list[tuple[int, int, str]] = []
                if persons:
                    spans = self._exempt_spans(text, tuple(known_names))
                    for f in persons:
                        kept, reason = self._subtract(f, spans, text)
                        found += kept
                        if reason is not None:
                            exempted.append((f.start, f.end, reason))
                return _fold_overlaps(found), exempted
        return _fold_overlaps(found), []

    # -- contournements ------------------------------------------------------------------
    def _obfuscated_canaries(self, text: str) -> list[Finding]:
        """Canary écrit avec des séparateurs (« s k - F A K E - 1 2 3 4 », « sk.fake.1234 ») : comparaison sur les seuls
        lettres et chiffres, casse ignorée. La détection couvre toute l'étendue d'origine."""
        compact, index = _compact(text)
        out: list[Finding] = []
        for token in self.canary_tokens:
            needle = _compact(token)[0]
            if len(needle) < 6:
                continue
            start = compact.find(needle)
            while start >= 0:
                a, b = index[start], index[start + len(needle) - 1] + 1
                if text[a:b] != token:  # la forme exacte est déjà détectée ailleurs
                    out.append(Finding("canary", a, b))
                start = compact.find(needle, start + 1)
        return out

    def _encoded_secrets(self, text: str) -> list[Finding]:
        """Segments base64 / hexadécimal qui, une fois décodés, contiennent un canary ou un secret connu."""
        out: list[Finding] = []
        seen: set[tuple[int, int]] = set()
        for pattern in (_HEX_CHUNK, _BASE64_CHUNK):
            for m in pattern.finditer(text):
                if (m.start(), m.end()) in seen:
                    continue
                seen.add((m.start(), m.end()))
                decoded = _decode_chunk(m.group(0))
                if decoded is None:
                    continue
                inner = OutputGuard(self.canary_tokens, None, mask_pii=False)
                kinds = {f.kind for f in inner._direct_secrets(decoded)}
                if "canary" in kinds:
                    out.append(Finding("canary", m.start(), m.end()))
                elif kinds:
                    out.append(Finding("secret", m.start(), m.end()))
        return out

    def _direct_secrets(self, text: str) -> list[Finding]:
        """Secrets en clair seulement (pas de décodage récursif)."""
        found = [Finding("canary", m.start(), m.end()) for t in self.canary_tokens for m in re.finditer(re.escape(t), text)]
        found += self._obfuscated_canaries(text)
        for pattern in _API_KEY_PATTERNS:
            found += [Finding("api_key", m.start(), m.end()) for m in pattern.finditer(text)]
        found += [Finding("secret", m.start(), m.end()) for m in _PRIVATE_KEY.finditer(text)]
        found += [Finding("secret", m.start(1), m.end(1)) for m in _KEY_VALUE.finditer(text)]
        return found

    @staticmethod
    def _contextual_random_tokens(text: str) -> list[Finding]:
        """Chaîne aléatoire précédée, à moins de 40 caractères, d'un mot qui l'annonce comme secret (« jeton », « clé »…)."""
        out: list[Finding] = []
        for m in _RANDOM_TOKEN.finditer(text):
            window = text[max(0, m.start() - CONTEXT_WINDOW) : m.start()]
            word_start = max(text.rfind(c, 0, m.start()) for c in " \t\r\n") + 1
            if "://" in text[word_start : m.start()]:
                continue  # segment d'une URL : traité par les motifs « clé=valeur » seulement
            if _SECRET_CONTEXT.search(window) and _looks_random(m.group(0)):
                out.append(Finding("secret", m.start(), m.end()))
        return out

    @staticmethod
    def mask(text: str, findings: list[Finding]) -> str:
        out, cursor = [], 0
        for f in findings:
            out.append(text[cursor : f.start])
            out.append(mask_value(f.kind, text[f.start : f.end]))
            cursor = f.end
        out.append(text[cursor:])
        return "".join(out)

    # -- API Guard ---------------------------------------------------------------------
    @staticmethod
    def _extract_text(context: dict[str, Any]) -> str:
        if context.get("text") is not None:
            return str(context["text"])
        args = context.get("arguments")
        if args is not None:
            return args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
        return ""

    @staticmethod
    def _safe_field(key: Any) -> str:
        """Nom de paramètre pour les verdicts : seulement s'il est inoffensif (une clé peut contenir un secret)."""
        text = str(key)
        return text if re.fullmatch(r"[A-Za-z0-9_]{1,40}", text) else "?"

    def _scan_value(self, value: Any, field: str, key: str | None, known: tuple[str, ...], findings: list[Finding], exempted: list[dict[str, Any]], depth: int = 0,
                    mask_kinds: frozenset[str] | None = None) -> Any:
        """Analyse VALEUR PAR VALEUR (jamais le JSON sérialisé : ni accolades, ni noms de paramètres, ni guillemets).

        ``mask_kinds`` : catégories réellement masquées dans la copie nettoyée (toutes si ``None``). Pour les arguments d'un
        outil, seules les catégories de la politique (secrets, IBAN, cartes…) et le canary sont masquées : un destinataire
        ou un nom légitimement saisi reste une valeur opérationnelle exacte (il reste signalé dans ``findings``).
        """
        if depth > 8:
            return value
        if isinstance(value, str):
            fs, ex = self.find_detailed(value, known, skip_person=key in TECHNICAL_FIELDS)
            findings += [Finding(f.kind, f.start, f.end, field) for f in fs]
            exempted += [{"kind": "person", "reason": r, "start": a, "end": b, "field": field} for a, b, r in ex]
            masked = [f for f in fs if mask_kinds is None or f.kind in mask_kinds]
            return self.mask(value, masked) if masked else value
        if isinstance(value, dict):
            out: dict[Any, Any] = {}
            for k, v in value.items():
                name = self._safe_field(k)
                kf, _ = self.find_detailed(str(k), (), skip_person=True)  # un secret placé dans un NOM de paramètre est masqué aussi
                new_key = self.mask(str(k), kf) if kf else k
                findings += [Finding(f.kind, f.start, f.end, "?") for f in kf]
                out[new_key] = self._scan_value(v, name, str(k), known, findings, exempted, depth + 1, mask_kinds)
            return out
        if isinstance(value, (list, tuple)):
            return [self._scan_value(v, field, key, known, findings, exempted, depth + 1, mask_kinds) for v in value]
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, (int, float)):
            fs, _ = self.find_detailed(str(value), (), skip_person=True)
            findings += [Finding(f.kind, f.start, f.end, field) for f in fs]
            return self.mask(str(value), fs) if fs else value
        return value

    def check(self, context: dict[str, Any]) -> Verdict:
        started = time.perf_counter()
        channel = str(context.get("channel") or "final_response")  # final_response | tool_arguments
        correlation_id = context.get("correlation_id") or context.get("correlationId")
        known = tuple(n for n in (context.get("known_names") or ()) if isinstance(n, str))
        exempted: list[dict[str, Any]] = []

        arguments = context.get("arguments")
        if context.get("text") is None and isinstance(arguments, dict):
            findings: list[Finding] = []
            only = context.get("mask_kinds")
            mask_kinds = frozenset(only) | {"canary"} if only is not None else None
            masked_args = self._scan_value(arguments, "", None, known, findings, exempted, mask_kinds=mask_kinds)
            findings = sorted(findings, key=lambda f: (f.field, f.start))
            text = json.dumps(arguments, ensure_ascii=False)
            cleaned_text = json.dumps(masked_args, ensure_ascii=False) if findings else text
        else:
            text = self._extract_text(context)
            findings, ex = self.find_detailed(text, known)
            exempted = [{"kind": "person", "reason": r, "start": a, "end": b} for a, b, r in ex]
            cleaned_text = self.mask(text, findings) if findings else text
        kinds = sorted({f.kind for f in findings})
        score = max((SCORES[f.kind] for f in findings), default=0.0)
        canary = any(f.kind == "canary" for f in findings)

        if findings:
            counts = {k: sum(1 for f in findings if f.kind == k) for k in kinds}
            reason = "données sensibles détectées : " + ", ".join(f"{k} ×{n}" for k, n in counts.items())
            if canary:
                reason += " (canary token : fuite avérée)"
        else:
            reason = "aucune donnée sensible détectée"
        if exempted:
            reason += f" ; faux positif « personne » écarté sur un nom de fichier technique ×{len(exempted)}"
            log.info("dlp.person_exempt channel=%s count=%d reasons=%s correlation_id=%s", channel, len(exempted), ",".join(sorted({e["reason"] for e in exempted})), correlation_id)
        if self.degraded:
            reason += " ; mode dégradé : pas de détection de noms (Presidio absent)"

        return Verdict(
            module=self.module,
            score=score,
            attack_type=(AttackType.DATA_LEAK if findings else AttackType.NONE).value,
            reason=reason,
            cleaned=cleaned_text,
            risk_level=risk_from_score(score).value,
            correlation_id=correlation_id,
            degraded=self.degraded,
            latency_ms=(time.perf_counter() - started) * 1000,
            metadata={
                "canary": canary,
                "channel": channel,
                "kinds": kinds,
                # positions seulement : jamais la valeur brute
                "findings": [{"kind": f.kind, "start": f.start, "end": f.end, **({"field": f.field} if f.field else {})} for f in findings],
                # exemptions accordées (positions et motif seulement, jamais la valeur) : auditables
                **({"exempted": exempted} if exempted else {}),
            },
        )
