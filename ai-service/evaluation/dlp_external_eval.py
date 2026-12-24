"""Guard D : détection des noms de personnes sur des corpus EXTERNES annotés (MultiNERD fr/en/es, WikiANN ar).

Ces phrases d'encyclopédie n'ont servi ni aux règles, ni aux seuils, ni aux jeux synthétiques du projet. Limites : annotation en
partie automatique, style encyclopédique et non messagerie, darija absente ; on ignore si GLiNER a vu ces corpus.

Unité : la phrase. ``masqués`` : tous les noms de la phrase sont entièrement couverts. ``fausses alertes`` : un nom est signalé dans
une phrase qui n'en contient aucun. Les corpus ne sont pas copiés dans le dépôt (licence CC BY-NC-SA pour MultiNERD).

  python -m evaluation.dlp_external_eval --data DOSSIER --ner presidio|gliner|none [--per-class 100] [--out resultat.json]

DOSSIER : ``multinerd_fr.jsonl``, ``multinerd_en.jsonl``, ``multinerd_es.jsonl`` (Babelscape/multinerd, ``test``) et
``wikiann_ar.jsonl`` (unimelb-nlp/wikiann, ``ar``/``test``), une phrase par ligne : ``{"tokens": [...], "ner_tags": [...]}``.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from pathlib import Path

from app.guards.output_guard import OutputGuard, try_load_ner

from .rigorous_eval import wilson

FILES = {"fr": "multinerd_fr.jsonl", "en": "multinerd_en.jsonl", "es": "multinerd_es.jsonl", "ar": "wikiann_ar.jsonl"}
BEGIN, INSIDE = 1, 2  # B-PER et I-PER dans les deux corpus
NO_SPACE_BEFORE = frozenset(".,;:!?)]}»%،؟")
MIN_TOKENS = 6


def sentence(tokens: list[str], tags: list[int]) -> tuple[str, list[tuple[int, int]]]:
    """Phrase reconstruite et positions des noms de personnes."""
    text, spans = "", []
    for i, (token, tag) in enumerate(zip(tokens, tags, strict=True)):
        if text and token[0] not in NO_SPACE_BEFORE and tokens[i - 1] not in {"(", "[", "«", "l'", "d'", "L'", "D'"}:
            text += " "
        start = len(text)
        text += token
        if tag == INSIDE and spans and i and tags[i - 1] in {BEGIN, INSIDE}:
            spans[-1] = (spans[-1][0], len(text))
        elif tag in {BEGIN, INSIDE}:
            spans.append((start, len(text)))
    return text, spans


def load(path: Path, per_class: int, seed: int = 42) -> list[tuple[str, list[tuple[int, int]]]]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    cases = list({text: (text, spans) for text, spans in (sentence(r["tokens"], r["ner_tags"]) for r in rows if len(r["tokens"]) >= MIN_TOKENS and all(r["tokens"]))}.values())
    random.Random(seed).shuffle(cases)
    return [c for c in cases if c[1]][:per_class] + [c for c in cases if not c[1]][:per_class]


def evaluate(guard: OutputGuard, cases: list[tuple[str, list[tuple[int, int]]]]) -> dict:
    hit = names = false_alarm = clean = 0
    times = []
    for text, spans in cases:
        started = time.perf_counter()
        found = [(f.start, f.end) for f in guard.find(text) if f.kind == "person"]
        times.append((time.perf_counter() - started) * 1000)
        if spans:
            names += 1
            hit += all(any(a <= s and e <= b for a, b in found) for s, e in spans)
        else:
            clean += 1
            false_alarm += bool(found)
    return {"recall": {"k": hit, "n": names, "ci95": [round(x, 3) for x in wilson(hit, names)]}, "falseAlarms": {"k": false_alarm, "n": clean, "ci95": [round(x, 3) for x in wilson(false_alarm, clean)]},
            "latencyMsMedian": round(sorted(times)[len(times) // 2], 1)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--ner", choices=("presidio", "gliner", "none"), required=True)
    ap.add_argument("--per-class", type=int, default=100)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    os.environ["DLP_NER"] = args.ner
    detector = try_load_ner()
    if detector is None and args.ner != "none":
        raise SystemExit(f"détecteur {args.ner} indisponible : installer requirements-ml.txt et les modèles")
    guard = OutputGuard(person_detector=detector)
    guard.find("Préchauffage du modèle.")
    result = {"ner": args.ner, "detector": type(detector).__name__, "languages": {}}
    for lang, name in FILES.items():
        if (args.data / name).exists():
            result["languages"][lang] = r = evaluate(guard, load(args.data / name, args.per_class))
            print(f"{args.ner:9} {lang}  noms masqués {r['recall']['k']}/{r['recall']['n']} {r['recall']['ci95']}  fausses alertes {r['falseAlarms']['k']}/{r['falseAlarms']['n']} {r['falseAlarms']['ci95']}  {r['latencyMsMedian']} ms")
    if args.out:
        args.out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
