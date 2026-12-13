"""Rapports d'évaluation hors schéma ``results.schema.json`` (sélection de modèles, phishing, DLP), exposés tels quels.

Ces fichiers sont produits par les scripts ``evaluation/`` (``select_best_model.py``, ``phishing/select_best.py``,
``dlp_benchmark.py``, ``dlp_person_eval.py``). Règles :

* aucun chiffre n'est calculé ici : seules des clés connues sont recopiées (liste blanche) ;
* les exemples textuels (erreurs, cas manqués, faux positifs) ne sont JAMAIS renvoyés : ils peuvent contenir des données de test
  sensibles ; seuls leurs effectifs le sont ;
* la provenance (nom du fichier, date de génération) accompagne chaque rapport.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STAMP = re.compile(r"(\d{8}T\d{6}Z)")
REPORT_PATTERNS = ("dlp_person_*.json", "guard_d_benchmark_*.json")


def is_report_file(path: Path) -> bool:
    """Fichier de rapport (hors schéma de résultats) attendu dans ``results/`` : lu par ce module, pas par ``load_results``."""
    return any(path.match(p) for p in REPORT_PATTERNS)


def _stamp(path: Path, data: dict | None = None) -> str | None:
    if data:
        for key in ("generatedAt", "date"):
            if isinstance(data.get(key), str):
                return data[key]
    m = STAMP.search(path.name)
    if not m:
        return None
    return datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).isoformat(timespec="seconds")


def _read(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _pick(d: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(d, dict):
        return {}
    return {k: d[k] for k in keys if k in d and (isinstance(d[k], (int, float, str, bool)) or d[k] is None or isinstance(d[k], dict))}


def _numbers(d: Any) -> dict[str, Any]:
    """Sous-dictionnaire de valeurs numériques seulement (ex. matrice de confusion, latence)."""
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def _latest(files: list[Path]) -> Path | None:
    return max(files, key=lambda p: (_stamp(p) or "", p.name)) if files else None


DET = ("n", "precision", "recall", "f1", "fpr", "threshold", "measured")


def guard_a_models(results_dir: Path) -> dict | None:
    files = sorted((results_dir / "model_selection").glob("model_selection_*.json"))
    path = _latest(files)
    data = _read(path) if path else None
    if not data or not isinstance(data.get("candidates"), dict):
        return None
    candidates = {}
    for name, c in data["candidates"].items():
        if not isinstance(c, dict):
            continue
        row = _pick(c, DET)
        row["confusion"] = _numbers(c.get("confusion"))
        row["latencyMs"] = _numbers(c.get("latencyMs"))
        row["falseNegatives"] = len(c.get("errors", {}).get("falseNegatives", []) or []) if isinstance(c.get("errors"), dict) else None
        row["falsePositives"] = len(c.get("errors", {}).get("falsePositives", []) or []) if isinstance(c.get("errors"), dict) else None
        candidates[str(name)[:60]] = row
    return {
        "file": f"model_selection/{path.name}", "generatedAt": _stamp(path), "runs": len(files),
        **_pick(data, ("best", "maxFpr", "seed", "nTrain", "nTrainExternal", "nHeldOut")), "candidates": candidates,
    }


PHISH = ("n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "measured", "threshold", "highThreshold", "officialThreshold",
         "latencyMsPerEmail")


def phishing(results_dir: Path) -> dict | None:
    files = sorted((results_dir / "phishing").glob("phishing_selection_*.json"))
    path = _latest(files)
    data = _read(path) if path else None
    if not data or not isinstance(data.get("rows"), dict):
        return None
    history = []
    for f in files:
        d = _read(f)
        if not d or not isinstance(d.get("rows"), dict):
            continue
        best = d.get("best")
        row = d["rows"].get(best) if isinstance(best, str) else None
        if isinstance(row, dict):
            history.append({"file": f"phishing/{f.name}", "generatedAt": _stamp(f), "best": best,
                            **_pick(row, ("n", "precision", "recall", "f1", "fpr"))})
    return {
        "file": f"phishing/{path.name}", "generatedAt": _stamp(path), "runs": len(files),
        **_pick(data, ("best", "maxFpr", "nTrain", "nTrainExternal", "nCalibration", "nReport", "nReportExternal")),
        "rows": {str(k)[:60]: _pick(v, PHISH) for k, v in data["rows"].items() if isinstance(v, dict)},
        "history": history,
    }


BENCH = ("n", "recallRuleKinds", "recallModelKinds", "recallOutOfScope", "falsePositiveRate")


def _bench(path: Path, data: dict) -> dict:
    m = data.get("metrics") if isinstance(data.get("metrics"), dict) else {}
    per_kind = {str(k)[:40]: _numbers(v) for k, v in (m.get("perKind") or {}).items() if isinstance(v, dict)}
    return {"file": path.name, "generatedAt": _stamp(path, data), "ner": data.get("ner"), "seed": data.get("seed"),
            **_pick(m, BENCH), "negatives": _numbers(m.get("negatives")), "latencyMs": _numbers(m.get("latencyMs")),
            "perKind": per_kind, "misses": len(m.get("misses") or []), "falsePositiveCases": len(m.get("falsePositiveCases") or [])}


def guard_d_benchmark(results_dir: Path) -> dict | None:
    files = sorted(results_dir.glob("guard_d_benchmark_*.json"))
    baseline = [f for f in files if "baseline" in f.name]
    current = [f for f in files if "baseline" not in f.name]
    out: dict[str, Any] = {}
    if baseline:
        d = _read(baseline[-1])
        if d:
            out["before"] = _bench(baseline[-1], d)
    if current:
        p = _latest(current)
        d = _read(p) if p else None
        if d and p:
            out["after"] = _bench(p, d)
    return out or None


DLP = ("cases", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "fpr", "fnr", "residual_leaks", "latency_ms_mean", "latency_ms_p95")


def dlp_person(results_dir: Path) -> dict | None:
    path = _latest(sorted(results_dir.glob("dlp_person_*.json")))
    data = _read(path) if path else None
    if not data:
        return None
    out: dict[str, Any] = {"file": path.name, "generatedAt": _stamp(path, data), **_pick(data, ("detector", "model_load_s", "max_rss_mb"))}
    for side in ("before", "after"):
        s = data.get(side)
        if isinstance(s, dict):
            out[side] = {**_pick(s, DLP), "perLanguage": {str(k)[:20]: _numbers(v) for k, v in (s.get("per_language") or {}).items()
                                                          if isinstance(v, dict)},
                         "errorCount": len(s.get("errors") or [])}
    return out


def load_reports(results_dir: Path) -> dict[str, Any]:
    return {"guardAModels": guard_a_models(results_dir), "phishing": phishing(results_dir),
            "guardDBenchmark": guard_d_benchmark(results_dir), "dlpPerson": dlp_person(results_dir)}
