"""Couche 3 — détection CONTEXTUELLE des noms de personne : score d'évidence calibré.

Cause profonde des faux positifs « [PERSONNE] » (audit, ``docs/security/guard-d-v2/audit.md``) : le NER statistique de spaCy
(``fr_core_news_md``) étiquette ``PER`` des mots en tête de phrase que son PROPRE étiqueteur morpho-syntaxique analyse comme des verbes
(« Veuillez » : VERB, Mood=Imp, VerbForm=Fin ; « Rédige » : VERB) ou des noms communs (« Félicitations »). Le NER et l'étiqueteur sont
deux têtes indépendantes du même modèle ; la V1 ne croisait jamais leurs sorties et se protégeait par des listes de mots.

La V2 remplace la décision binaire par un SCORE D'ÉVIDENCE, calculé pour chaque candidat à partir d'indices linguistiques
indépendants d'une liste de mots :

=====================================================  =========
indice                                                 poids
=====================================================  =========
candidat issu du NER (Presidio ``PERSON``)             base 0,55
candidat ``MISC`` du modèle ou indice de contexte      base 0,30
salutation / civilité / signature devant le nom         +0,35
préposition ou verbe de communication devant le nom     +0,15
sens de prénom (vecteurs du modèle)                     +0,25
forme de nom complet (2-3 noms propres capitalisés)     +0,10
INCOHÉRENCE MORPHO-SYNTAXIQUE : aucun token nominal      -0,60
(verbe conjugué/infinitif, mot-outil, nom commun connu)
sens technique, glossaire de domaine, marque/produit     -0,60
déterminant devant / nom tête technique (sans indice)   -0,35
=====================================================  =========

Le candidat est retenu si son score atteint ``DLP_PERSON_THRESHOLD`` (0,45 par défaut, réglé sur le split de CALIBRATION du benchmark,
jamais sur le test). La coordination avec une entité technique (« Wazuh et Splunk ») est conservée de la V1. Dans le doute (score au
seuil), on masque : sur-masquer plutôt que fuir. Seule la catégorie ``person`` passe par ici.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from ..output_guard import Finding, PresidioDetector, _fold_overlaps, _split_on_lines, _trim_edges
from ..person_context import _CAP_NAME, _COORD, _DETERMINER

NON_NAME_POS = frozenset({"VERB", "AUX", "ADP", "DET", "PRON", "CCONJ", "SCONJ", "ADV", "INTJ", "PART", "NUM", "SYM", "PUNCT", "ADJ"})
WEIGHTS = {
    "base_ner": 0.55, "base_weak": 0.30, "strong_cue": 0.35, "weak_cue": 0.15, "sense_person": 0.25, "full_name": 0.10,
    "pos_inconsistent": -0.60, "technical": -0.60, "determiner_or_head": -0.35,
    "coordinated_person": 0.20, "propn_subject": 0.15, "unsupported_script": -0.60,
}
# Écritures pour lesquelles les modèles spaCy chargés (fr, en) ont une compétence : un candidat dans une autre écriture (arabe)
# n'est pas une prédiction fiable de ces modèles (documenté : un modèle multilingue est nécessaire, E4/E5).
_LATIN = re.compile(r"^[\s\-'.A-Za-zÀ-ÖØ-öø-ÿĀ-ž]+$")
_ABBREVIATION = re.compile(r"^(?:[A-Z]\.){2,}[A-Z]?\.?$|^[A-Z]{2,4}$")
_COORD_RIGHT = re.compile(r"\s*(?:,|et|and|&)\s+([A-ZÀ-Ö][a-zà-öø-ÿ]+(?:\s[A-ZÀ-Ö][a-zà-öø-ÿ]+)?)(?![\w-])")
_ENUM_SEP = re.compile(r"\s+(?:et|and|&)\s+|,\s+")
_ARABIZI = re.compile(r"[A-Za-z]+[2-9][A-Za-z]*|[2-9][A-Za-z]+")
DEFAULT_THRESHOLD = 0.45


@dataclass(frozen=True)
class Scored:
    start: int
    end: int
    score: float
    evidence: tuple[str, ...]


def threshold() -> float:
    try:
        return float(os.environ.get("DLP_PERSON_THRESHOLD", DEFAULT_THRESHOLD))
    except ValueError:
        return DEFAULT_THRESHOLD


class ContextualPersonDetector(PresidioDetector):
    """Presidio/spaCy (mêmes modèles que la V1, aucun téléchargement supplémentaire) + score d'évidence."""

    name = "presidio-spacy+evidence"

    def __init__(self, languages: tuple[str, ...] = ("en", "fr"), person_threshold: float | None = None) -> None:
        super().__init__(languages)
        self.threshold = threshold() if person_threshold is None else person_threshold
        self.last_scores: list[Scored] = []  # diagnostic du dernier appel (positions et score, jamais de valeur)

    # -- indices ---------------------------------------------------------------------------------------------------------
    @staticmethod
    def _pos_inconsistent(tokens, nlp) -> bool:
        """Aucun token du candidat ne peut être un nom propre selon l'étiqueteur morpho-syntaxique du MÊME modèle."""
        words = [t for t in tokens if any(c.isalpha() for c in t.text)]
        if not words:
            return True
        for t in words:
            if t.pos_ == "PROPN" or t.pos_ == "X":
                return False
            if t.pos_ == "NOUN":
                lower = t.text.lower()
                known = nlp is not None and nlp.vocab[lower].has_vector and lower != t.text  # nom commun connu, capitalisé par position
                if not known:
                    return False
                continue
            if t.pos_ not in NON_NAME_POS:
                return False
        return True

    @classmethod
    def _non_name_token(cls, tok, nlp) -> bool:
        t = tok.text
        if _ABBREVIATION.match(t) or _ARABIZI.fullmatch(t) or not any(c.isalpha() for c in t):
            return True
        return cls._pos_inconsistent([tok], nlp)

    @staticmethod
    def _lowercase_common(text: str, tok, nlp) -> bool:
        """Premier mot de phrase d'un candidat de plusieurs mots : en minuscule, le modèle y voit un nom commun, un adjectif ou un verbe
        hors de toute entité (« Identifiant Drive », « Webhook Slack ») -> la majuscule ne vient que de la position."""
        from ..output_guard import _sentence_initial

        if nlp is None or not _sentence_initial(text, tok.idx):
            return False
        end = text.find("\n", tok.idx)
        sentence = text[tok.idx: end if end != -1 else min(len(text), tok.idx + 160)]
        try:
            doc = nlp(sentence[:1].lower() + sentence[1:])
        except Exception:  # noqa: BLE001
            return False
        first = doc[0] if len(doc) else None
        return first is not None and first.pos_ in {"NOUN", "ADJ", "VERB"} and not any(e.start == 0 for e in doc.ents)

    @staticmethod
    def _case_probe_verb(text: str, a: int, b: int, nlp) -> bool:
        """Sonde de casse (héritée de la V1, sans liste) : un PREMIER mot de phrase qui, en minuscule, est un verbe conjugué ou un
        mot-outil pour le modèle (« Traduis » -> « traduis » : VERB, lemme « traduire ») n'est pas un nom ; seulement si le candidat
        est ce seul mot."""
        from ..output_guard import _sentence_initial

        if nlp is None or not _sentence_initial(text, a) or " " in text[a:b].strip():
            return False
        stop = min(len(text), a + 160)
        for mark in ".!?\n":
            pos = text.find(mark, b, stop)
            if pos != -1:
                stop = pos + 1
        try:
            doc = nlp(text[a].lower() + text[a + 1: stop])
        except Exception:  # noqa: BLE001 - sonde impossible : aucun indice
            return False
        first = doc[0] if len(doc) else None
        if first is None:
            return False
        return (first.pos_ in {"VERB", "AUX"} and first.lemma_.casefold() != first.text.casefold()) or first.is_stop

    def score_candidates(self, text: str, lang: str) -> list[Scored]:
        nlp = self._nlp(lang)
        ctx = self._context
        doc = nlp(text) if nlp is not None else None
        raw: list[tuple[int, int, str]] = []
        for r in self._engine.analyze(text=text, language=lang, entities=["PERSON"]):
            if r.score >= 0.6:
                raw.append((r.start, r.end, "ner"))
        if doc is not None:
            raw += [(e.start_char, e.end_char, "misc") for e in doc.ents if e.label_ == "MISC"]
            blocked = [(e.start_char, e.end_char) for e in doc.ents if e.label_ in {"LOC", "GPE", "ORG", "FAC"}]
        else:
            blocked = []
        if ctx is not None:
            for m in _CAP_NAME.finditer(text):
                for w in re.finditer(r"\S+", m.group()):
                    start = m.start() + w.start()
                    if ctx.cue(text, start) is not None:
                        raw.append((start, m.end(), "cue"))
                        break
        scored: list[Scored] = []
        seen: set[tuple[int, int]] = set()
        # Une énumération « Omar et Hind », « Nora Haddad, Amine Zouiten » est découpée : une entité par nom.
        pieces: list[tuple[int, int, str]] = []
        for a0, b0, source in raw:
            cut = a0
            for m in _ENUM_SEP.finditer(text, a0, b0):
                pieces.append((cut, m.start(), source))
                cut = m.end()
            pieces.append((cut, b0, source))
        for a0, b0, source in pieces:
            for part in _split_on_lines(text, Finding("person", a0, b0)):
                span = _trim_edges(text, part.start, part.end, nlp)
                if span is None or span in seen:
                    continue
                seen.add(span)
                a, b = span
                value = text[a:b]
                words = re.findall(r"[^\W\d_]+(?:[-'][^\W\d_]+)*", value)
                if not words or len(words) > 5:
                    continue
                s = WEIGHTS["base_ner"] if source == "ner" else WEIGHTS["base_weak"]
                ev = [source]
                cue = ctx.cue(text, a) if ctx is not None else None
                if cue == "strong":
                    s += WEIGHTS["strong_cue"]
                    ev.append("strong_cue")
                elif cue == "weak":
                    s += WEIGHTS["weak_cue"]
                    ev.append("weak_cue")
                sense = ctx._span_sense(words) if ctx is not None else None
                if sense == "person":
                    s += WEIGHTS["sense_person"]
                    ev.append("sense_person")
                tokens = [t for t in doc if a <= t.idx < b] if doc is not None else []
                # Bords : un token qui ne peut pas faire partie d'un nom (mot-outil, verbe, nom commun connu, sigle, arabizi) est
                # retiré du candidat (« Identifiant Drive » -> « Drive », « Hada RIB » -> « Hada »). Positions recalculées.
                def first_name(tok) -> bool:
                    return ctx is not None and tok.is_alpha and ctx.sense(tok.text) == "person"  # vecteur de prénom : jamais retiré

                while len(tokens) > 1 and not first_name(tokens[0]) and (self._non_name_token(tokens[0], nlp) or self._lowercase_common(text, tokens[0], nlp)):
                    tokens.pop(0)
                while len(tokens) > 1 and not first_name(tokens[-1]) and self._non_name_token(tokens[-1], nlp):
                    tokens.pop()
                if tokens and (tokens[0].idx, tokens[-1].idx + len(tokens[-1].text)) != (a, b):
                    a, b = tokens[0].idx, tokens[-1].idx + len(tokens[-1].text)
                    value = text[a:b]
                    words = re.findall(r"[^\W\d_]+(?:[-'][^\W\d_]+)*", value) or words
                if not _LATIN.match(value) and cue != "strong":
                    s += WEIGHTS["unsupported_script"]
                    ev.append("unsupported_script")
                # Conflit d'indices : si les vecteurs du modèle donnent un sens de PRÉNOM, l'étiquette « nom commun » seule ne suffit pas.
                if tokens and sense != "person" and (self._pos_inconsistent(tokens, nlp) or all(self._non_name_token(t, nlp) for t in tokens if t.is_alpha or "." in t.text)
                               or self._case_probe_verb(text, a, b, nlp)):
                    s += WEIGHTS["pos_inconsistent"]
                    ev.append("pos_inconsistent")
                propn = [t for t in tokens if t.pos_ == "PROPN" and t.text[:1].isupper()]
                if 2 <= len(propn) <= 3 and len(propn) == len([t for t in tokens if t.is_alpha]):
                    s += WEIGHTS["full_name"]
                    ev.append("full_name")
                technical = sense == "tech" or (ctx is not None and (ctx._in_lexicon(value) or (cue != "strong" and ctx.brand(text, a, b, words))))
                if technical and cue != "strong":
                    s += WEIGHTS["technical"]
                    ev.append("technical")
                if cue is None and (_DETERMINER.search(text[max(0, a - 8): a]) or (doc is not None and ctx is not None and ctx._head_is_technical(doc, a, b, lang))):
                    s += WEIGHTS["determiner_or_head"]
                    ev.append("determiner_or_head")
                if tokens and doc is not None and all(t.pos_ == "PROPN" for t in tokens if t.is_alpha) and any(
                        t.dep_ in {"nsubj", "nsubj:pass"} and t.head.pos_ in {"VERB", "AUX"} for t in tokens) and "technical" not in ev:
                    s += WEIGHTS["propn_subject"]
                    ev.append("propn_subject")
                if source != "ner" and cue != "strong" and any(x <= a < y for x, y in blocked):
                    continue  # lieu / organisation selon le modèle, sans indice fort de personne
                if source != "ner" and not value[:1].isupper():
                    continue
                scored.append(Scored(a, b, round(s, 3), tuple(ev)))
        return scored

    def detect(self, text: str) -> list[Finding]:
        if not text.strip():
            return []
        out: list[Finding] = []
        diagnostics: list[Scored] = []
        for lang in self._language(text):
            scored = self.score_candidates(text, lang)
            diagnostics += scored
            # Coordination avec une personne déjà retenue (« Omar et Hind », « Lina et son manager … ») : même nature.
            strong = [c for c in scored if c.score >= self.threshold]
            boosted = []
            for c in scored:
                if c.score < self.threshold and "technical" not in c.evidence and "pos_inconsistent" not in c.evidence and any(
                        _COORD.match(text[c.end: r.start]) or _COORD.match(text[r.end: c.start]) for r in strong
                        if (c.end <= r.start and r.start - c.end <= 6) or (r.end <= c.start and c.start - r.end <= 6)):
                    c = Scored(c.start, c.end, round(c.score + WEIGHTS["coordinated_person"], 3), (*c.evidence, "coordinated_person"))
                boosted.append(c)
            # Nom propre coordonné à droite d'une personne retenue, que le modèle n'a pas proposé (« Omar et Hind »).
            known = {(c.start, c.end) for c in boosted}
            for r in strong:
                m = _COORD_RIGHT.match(text, r.end)
                if m and (m.start(1), m.end(1)) not in known and not (self._context and (self._context._in_lexicon(m.group(1))
                                                                                      or self._context._span_sense(m.group(1).split()) == "tech")):
                    boosted.append(Scored(m.start(1), m.end(1), round(WEIGHTS["base_weak"] + WEIGHTS["coordinated_person"], 3), ("coordination", "coordinated_person")))
            scored = boosted
            kept = [c for c in scored if c.score >= self.threshold]
            rejected = [c for c in scored if c.score < self.threshold and ("technical" in c.evidence or "determiner_or_head" in c.evidence)]
            # Coordination avec une entité technique (« Wazuh et Splunk ») : même nature, sauf indice de personne.
            changed = True
            while changed:
                changed = False
                for c in list(kept):
                    if "strong_cue" in c.evidence or "weak_cue" in c.evidence or "sense_person" in c.evidence:
                        continue
                    if any(_COORD.match(text[c.end: r.start]) or _COORD.match(text[r.end: c.start]) for r in rejected
                           if (c.end <= r.start and r.start - c.end <= 6) or (r.end <= c.start and c.start - r.end <= 6)):
                        kept.remove(c)
                        rejected.append(c)
                        changed = True
            out += [Finding("person", c.start, c.end) for c in kept]
        self.last_scores = diagnostics
        return _fold_overlaps(out)


__all__ = ["ContextualPersonDetector", "DEFAULT_THRESHOLD", "WEIGHTS"]
