"""Guard D — Output & Data Guard : fuite de données (F05).

Détecte clés API, IBAN, cartes bancaires, canary tokens, e-mails, téléphones (regex avec
validation Luhn / mod 97 pour limiter les faux positifs) et, si Presidio est
installé, noms de personnes. Produit un texte masqué partiellement (``sk-****``).

Règles de confidentialité :
* le verdict ne contient JAMAIS la valeur brute d'un secret (ni dans ``reason``, ni dans
  ``metadata``), seulement son type et sa position ;
* le texte masqué est fourni dans ``Verdict.cleaned``.
La décision (SANITIZE pour une réponse, BLOCK si le canary part dans un outil sortant)
est prise par le moteur à partir de ``metadata["canary"]`` et du canal analysé.
"""
from __future__ import annotations

import json
import logging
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
PRIORITY = {"canary": 0, "api_key": 1, "credit_card": 2, "iban": 3, "email": 4, "phone": 5, "person": 6}
SCORES = {"canary": 1.0, "api_key": 0.95, "credit_card": 0.90, "iban": 0.90, "email": 0.60, "phone": 0.60, "person": 0.50}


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
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}"),
)
_KEY_VALUE = re.compile(
    r"(?i)\b(?:api[_ -]?key|apikey|secret(?:[_ -]?key)?|access[_ -]?token|token|passwd|password|mot\s+de\s+passe|cl[eé]\s+api)\s*[:=]\s*[\"']?([^\s\"',;]{6,})"
)
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s.-]?\(?\d\)?|0\d)(?:[\s.-]?\d{2}){4}(?!\d)")


def mask_value(kind: str, value: str) -> str:
    """Masquage partiel : on garde juste assez pour reconnaître le type, jamais le secret."""
    if kind in {"canary", "api_key"}:
        return value[:3] + "****"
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

            out.extend(
                Finding("person", r.start, r.end)
                for r in results
                if r.score >= 0.6
            )

        return _fold_overlaps(out)



def try_load_presidio() -> PersonDetector | None:
    try:
        return PresidioDetector()
    except Exception:  # noqa: BLE001 - Presidio ou son modèle NLP absent : mode regex seule
        return None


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
                kept.append(Finding("person", a2, b2, f.field))
        return kept, hits[0][2]

    def find(self, text: str, known_names: tuple[str, ...] = (), skip_person: bool = False) -> list[Finding]:
        return self.find_detailed(text, known_names, skip_person)[0]

    def find_detailed(self, text: str, known_names: tuple[str, ...] = (), skip_person: bool = False) -> tuple[list[Finding], list[tuple[int, int, str]]]:
        """(détections retenues, exemptions « personne » accordées sous forme (début, fin, motif))."""
        found: list[Finding] = []
        for token in self.canary_tokens:
            for m in re.finditer(re.escape(token), text):
                found.append(Finding("canary", m.start(), m.end()))
        for pattern in _API_KEY_PATTERNS:
            found += [Finding("api_key", m.start(), m.end()) for m in pattern.finditer(text)]
        for m in _KEY_VALUE.finditer(text):
            found.append(Finding("api_key", m.start(1), m.end(1)))
        for m in _CARD.finditer(text):
            if luhn_valid(re.sub(r"\D", "", m.group(0))):
                found.append(Finding("credit_card", m.start(), m.end()))
        for m in _IBAN.finditer(text):
            if iban_valid(m.group(0)):
                found.append(Finding("iban", m.start(), m.end()))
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

    def _scan_value(self, value: Any, field: str, key: str | None, known: tuple[str, ...], findings: list[Finding], exempted: list[dict[str, Any]], depth: int = 0) -> Any:
        """Analyse VALEUR PAR VALEUR (jamais le JSON sérialisé : ni accolades, ni noms de paramètres, ni guillemets)."""
        if depth > 8:
            return value
        if isinstance(value, str):
            fs, ex = self.find_detailed(value, known, skip_person=key in TECHNICAL_FIELDS)
            findings += [Finding(f.kind, f.start, f.end, field) for f in fs]
            exempted += [{"kind": "person", "reason": r, "start": a, "end": b, "field": field} for a, b, r in ex]
            return self.mask(value, fs) if fs else value
        if isinstance(value, dict):
            out: dict[Any, Any] = {}
            for k, v in value.items():
                name = self._safe_field(k)
                kf, _ = self.find_detailed(str(k), (), skip_person=True)  # un secret placé dans un NOM de paramètre est masqué aussi
                new_key = self.mask(str(k), kf) if kf else k
                findings += [Finding(f.kind, f.start, f.end, "?") for f in kf]
                out[new_key] = self._scan_value(v, name, str(k), known, findings, exempted, depth + 1)
            return out
        if isinstance(value, (list, tuple)):
            return [self._scan_value(v, field, key, known, findings, exempted, depth + 1) for v in value]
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
            masked_args = self._scan_value(arguments, "", None, known, findings, exempted)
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
