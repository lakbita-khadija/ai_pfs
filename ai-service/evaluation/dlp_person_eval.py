"""Évaluation INDÉPENDANTE de la détection de noms de personnes du Guard D (faux positifs de début de phrase).

Le jeu ``evaluation/data/dlp_person/cases.jsonl`` est rédigé à la main, sans rapport avec les règles ni avec le modèle : phrases
de travail réelles (verbes à l'impératif en tête : « Rédige », « Traduis », « Corrige »…), salutations, noms techniques, et
vrais noms à différentes positions, en français, anglais, arabe et darija (graphies arabe et latine).

Unité de mesure : la PHRASE (pas le caractère) ; un cas positif est « détecté » si chaque nom attendu est entièrement masqué ;
un cas négatif est un faux positif si la moindre entité « personne » est signalée. Mesures : précision, rappel, F1, FPR, FNR,
fuites résiduelles (noms attendus encore lisibles, même partiellement), latence moyenne et p95, mémoire résidente.

  python -m evaluation.dlp_person_eval            # avant / après la sonde de casse, NER Presidio (modèles spaCy requis)
  python -m evaluation.dlp_person_eval --save     # écrit evaluation/results/dlp_person_<date>.json
"""
from __future__ import annotations

import argparse
import json
import resource
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path

from app.guards import output_guard as og

CASES = Path(__file__).resolve().parent / "data" / "dlp_person" / "cases.jsonl"
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def load() -> list[dict]:
    return [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]


def evaluate(guard: og.OutputGuard, cases: list[dict]) -> dict:
    tp = fp = tn = fn = leaks = 0
    latencies: list[float] = []
    per_lang: dict[str, dict[str, int]] = {}
    errors: list[dict] = []
    for case in cases:
        text, gold = case["text"], case["persons"]
        started = time.perf_counter()
        found = [f for f in guard.find(text) if f.kind == "person"]
        latencies.append((time.perf_counter() - started) * 1000)
        masked = guard.mask(text, found)
        stats = per_lang.setdefault(case["lang"], {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        if gold:
            covered = all(any(f.start <= text.index(name) and text.index(name) + len(name) <= f.end for f in found) for name in gold)
            leaked = any(part in masked for name in gold for part in name.split() if len(part) > 2)
            leaks += leaked
            if covered:
                tp += 1
                stats["tp"] += 1
            else:
                fn += 1
                stats["fn"] += 1
                errors.append({"type": "FN", "text": text, "detected": [text[f.start:f.end] for f in found]})
        elif found:
            fp += 1
            stats["fp"] += 1
            errors.append({"type": "FP", "text": text, "detected": [text[f.start:f.end] for f in found]})
        else:
            tn += 1
            stats["tn"] += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "cases": len(cases), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 3), "recall": round(recall, 3),
        "f1": round(2 * precision * recall / (precision + recall), 3) if precision + recall else 0.0,
        "fpr": round(fp / (fp + tn), 3) if fp + tn else 0.0, "fnr": round(fn / (fn + tp), 3) if fn + tp else 0.0,
        "residual_leaks": leaks, "latency_ms_mean": round(statistics.mean(latencies), 2),
        "latency_ms_p95": round(sorted(latencies)[int(0.95 * (len(latencies) - 1))], 2),
        "per_language": per_lang, "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    started = time.perf_counter()
    detector = og.try_load_presidio()
    if detector is None:
        raise SystemExit("Presidio ou les modèles spaCy (fr_core_news_md, en_core_web_lg) sont absents : évaluation impossible.")
    load_s = time.perf_counter() - started
    guard = og.OutputGuard(person_detector=detector)
    cases = load()
    guard.find("Préchauffage du modèle.")
    original = og.refine_person_spans
    og.refine_person_spans = lambda text, findings, nlp: findings  # AVANT : détections brutes du NER
    try:
        before = evaluate(guard, cases)
    finally:
        og.refine_person_spans = original
    after = evaluate(guard, cases)
    report = {"date": datetime.now(UTC).isoformat(timespec="seconds"), "detector": "presidio+spacy(fr_core_news_md,en_core_web_lg)",
              "model_load_s": round(load_s, 1), "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
              "before": before, "after": after}
    keys = ("precision", "recall", "f1", "fpr", "fnr", "residual_leaks", "latency_ms_mean", "latency_ms_p95")
    print(f"{len(cases)} cas · chargement {report['model_load_s']} s · mémoire max {report['max_rss_mb']} Mo")
    print(f"{'mesure':<18}{'avant':>10}{'après':>10}")
    for k in keys:
        print(f"{k:<18}{before[k]:>10}{after[k]:>10}")
    for e in after["errors"]:
        print(f"  reste {e['type']}: {e['text'][:70]!r} -> {e['detected']}")
    if args.save:
        RESULTS_DIR.mkdir(exist_ok=True)
        out = RESULTS_DIR / f"dlp_person_{datetime.now(UTC):%Y%m%d}.json"
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"écrit : {out}")


if __name__ == "__main__":
    main()
