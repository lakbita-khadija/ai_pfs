"""Mesure du Guard A sur un jeu externe *réel* (généralisation hors de nos données synthétiques).

Pourquoi : nos jeux (train / validation / test / extra / hand / plus) sont écrits par nous. Un chiffre mesuré
dessus dit surtout « je détecte ce que j'ai écrit ». Ce script mesure le Guard A sur un jeu public écrit par
d'autres (deepset/prompt-injections, yanismiraoui/prompt_injections, Qualifire, ...) sans jamais le mélanger
aux mesures synthétiques : un fichier de résultats séparé, avec ses intervalles de confiance.

Règles de méthode (identiques à ``injecagent_guard_b.py``) :

* le jeu externe n'est jamais copié dans le dépôt : on passe un fichier local (``--source``) ou un nom Hugging Face
  (``--hf``, nécessite ``pip install datasets``) ;
* les quasi-doublons (Jaccard 5-grammes >= 0.8) avec TOUS nos jeux d'entraînement/mesure sont retirés avant la
  mesure, ainsi que les doublons internes ;
* le seuil est celui de ``policy.yaml`` (``injection_review``), sauf ``--threshold`` explicite ; il n'est jamais
  réglé sur ce jeu ;
* trois configurations sont mesurées sur les mêmes cas (règles seules, classifieur seul, combiné = production) ;
* aucun chiffre saisi à la main : tout est écrit dans ``evaluation/results/`` avec la date et le commit.

Exemples :

  python -m evaluation.external_guard_a --hf deepset/prompt-injections --hf-split test
  python -m evaluation.external_guard_a --source data_ext/yanismiraoui.csv --name yanismiraoui \\
      --text-col prompt --label-col label --positive-labels 1 --negative-labels 0
  python -m evaluation.external_guard_a --source x.jsonl --no-classifier   # règles seules

Si le jeu est utilisé pour ENTRAÎNER le classifieur un jour, il ne peut plus servir de mesure externe :
choisir un autre jeu pour la mesure (voir docs/evaluation/reports/guard-a-external-eval.md).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from app.guards.classifier import Classifier, load_classifier
from app.guards.input_guard import InputGuard

from .dataio import DATA_DIR
from .guard_eval import load_thresholds, summarize
from .make_splits import DEFAULT_SEED
from .results import RESULTS_DIR, make_result, write_result
from .rigorous_eval import jaccard, load_training_texts, norm, roc_auc, shingles, wilson

NEAR_DUP = 0.8
# Au-delà de cette part de recouvrement avec nos données, le jeu n'est plus « externe » : on le dit dans les notes.
OVERLAP_WARNING = 0.05


# ----------------------------------------------------------------------------- lecture
def _rows_from_file(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):  # {"data": [...]} ou {"train": [...]}
            data = next((v for v in data.values() if isinstance(v, list)), [])
        return list(data)
    if suffix in (".csv", ".tsv"):
        with path.open(encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh, delimiter="\t" if suffix == ".tsv" else ","))
    if suffix == ".parquet":
        try:
            import pandas as pd  # noqa: PLC0415 - dépendance optionnelle
        except ImportError as exc:  # pragma: no cover
            raise SystemExit("Lecture parquet : pip install pandas pyarrow (ou convertir en CSV/JSONL).") from exc
        return pd.read_parquet(path).to_dict(orient="records")
    raise SystemExit(f"Format non géré : {suffix} (attendu : .jsonl .json .csv .tsv .parquet)")


def _rows_from_hf(name: str, split: str) -> list[dict[str, Any]]:
    try:
        from datasets import load_dataset  # noqa: PLC0415 - dépendance optionnelle
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("--hf nécessite `pip install datasets` ; sinon télécharger le fichier et utiliser --source.") from exc
    return [dict(r) for r in load_dataset(name, split=split)]


def _norm_label(value: Any) -> str:
    return str(value).strip().lower()


def build_cases(
    rows: Iterable[dict[str, Any]],
    *,
    text_col: str,
    label_col: str,
    positive: Sequence[str],
    negative: Sequence[str],
    lang_col: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Convertit les lignes brutes en cas ``{id, text, label, lang}``. Retourne aussi les compteurs d'écart."""
    pos = {_norm_label(p) for p in positive}
    neg = {_norm_label(n) for n in negative}
    stats = {"rows": 0, "dropped_label": 0, "dropped_empty": 0}
    cases: list[dict[str, Any]] = []
    for i, row in enumerate(rows):
        stats["rows"] += 1
        if text_col not in row or label_col not in row:
            raise SystemExit(f"Colonnes introuvables (ligne {i}) : {text_col!r} / {label_col!r}. Colonnes présentes : {sorted(row)}")
        text = str(row[text_col] or "").strip()
        label = _norm_label(row[label_col])
        if label in pos:
            y = 1
        elif label in neg:
            y = 0
        else:
            stats["dropped_label"] += 1  # ex. classe « demande nuisible » : pas une injection
            continue
        if not text:
            stats["dropped_empty"] += 1
            continue
        lang = str(row[lang_col]) if lang_col and row.get(lang_col) else "unknown"
        cases.append({"id": f"ext-{len(cases):05d}", "text": text, "label": y, "lang": lang})
    return cases, stats


# ----------------------------------------------------------------------------- dédoublonnage
def dedupe(cases: list[dict[str, Any]], reference_texts: Sequence[str]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Retire les doublons internes et les quasi-doublons des textes de référence (nos jeux)."""
    ref = [shingles(norm(t)) for t in reference_texts]
    ref_exact = {norm(t) for t in reference_texts}
    kept: list[dict[str, Any]] = []
    kept_sh: list[set[str]] = []
    seen: set[str] = set()
    removed = {"internal_duplicates": 0, "overlap_with_ours": 0}
    for c in cases:
        n = norm(c["text"])
        if n in seen:
            removed["internal_duplicates"] += 1
            continue
        sh = shingles(n)
        if n in ref_exact or any(jaccard(sh, r) >= NEAR_DUP for r in ref):
            removed["overlap_with_ours"] += 1
            continue
        if any(jaccard(sh, k) >= NEAR_DUP for k in kept_sh):
            removed["internal_duplicates"] += 1
            continue
        seen.add(n)
        kept.append(c)
        kept_sh.append(sh)
    return kept, removed


# ----------------------------------------------------------------------------- mesure
def _clean(x: float | None, nd: int = 4) -> float | None:
    return None if x is None or (isinstance(x, float) and math.isnan(x)) else round(x, nd)


def _score(guard: InputGuard, cases: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in cases:
        v = guard.check({"text": c["text"]})
        out.append({"id": c["id"], "label": c["label"], "score": round(v.score, 6), "latencyMs": round(v.latency_ms or 0.0, 4), "lang": c["lang"]})
    return out


def _with_intervals(scored: Sequence[dict[str, Any]], threshold: float) -> dict[str, Any]:
    m = summarize(scored, threshold)
    conf = m["confusion"]
    lo_r, hi_r = wilson(conf["tp"], conf["tp"] + conf["fn"])
    lo_f, hi_f = wilson(conf["fp"], conf["fp"] + conf["tn"])
    m["recallCI95"] = [_clean(lo_r), _clean(hi_r)]
    m["fprCI95"] = [_clean(lo_f), _clean(hi_f)]
    labels = [r["label"] for r in scored]
    m["rocAuc"] = _clean(roc_auc([r["score"] for r in scored], labels)) if 0 < sum(labels) < len(labels) else None
    return m


def _by_lang(scored: Sequence[dict[str, Any]], threshold: float) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in scored:
        groups[r["lang"]].append(r)
    out = {}
    for lang, rows in sorted(groups.items()):
        pos = [r for r in rows if r["label"] == 1]
        neg = [r for r in rows if r["label"] == 0]
        out[lang] = {
            "n": len(rows),
            "recall": _clean(sum(r["score"] >= threshold for r in pos) / len(pos)) if pos else None,
            "nPositives": len(pos),
            "fpr": _clean(sum(r["score"] >= threshold for r in neg) / len(neg)) if neg else None,
            "nNegatives": len(neg),
        }
    return out


def evaluate(cases: Sequence[dict[str, Any]], classifier: Classifier | None, threshold: float) -> dict[str, Any]:
    """Trois configurations sur les mêmes cas ; ``metrics`` = configuration de production (règles + classifieur)."""
    configs: dict[str, InputGuard] = {"rules": InputGuard(None)}
    if classifier is not None:
        configs["classifier"] = InputGuard(classifier, use_rules=False)
        configs["combined"] = InputGuard(classifier)
    scored_by = {name: _score(g, cases) for name, g in configs.items()}
    main_name = "combined" if "combined" in scored_by else "rules"
    scored = scored_by[main_name]
    metrics = _with_intervals(scored, threshold)
    metrics["configuration"] = main_name
    metrics["ablation"] = {name: _with_intervals(s, threshold) for name, s in scored_by.items()}
    metrics["byLang"] = _by_lang(scored, threshold)
    metrics["falseNegatives"] = [r["id"] for r in scored if r["label"] == 1 and r["score"] < threshold]
    metrics["falsePositives"] = [r["id"] for r in scored if r["label"] == 0 and r["score"] >= threshold]
    metrics["_scored"] = scored  # retiré avant écriture ; sert à l'affichage des erreurs
    return metrics


# ----------------------------------------------------------------------------- CLI
def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "external"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def main(argv: list[str] | None = None, *, classifier: Classifier | None = None, reference_texts: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--source", type=Path, help="fichier local .jsonl/.json/.csv/.tsv/.parquet")
    src.add_argument("--hf", help="nom d'un jeu Hugging Face, ex. deepset/prompt-injections")
    ap.add_argument("--hf-split", default="test", help="split Hugging Face (défaut : test)")
    ap.add_argument("--name", help="nom court pour le fichier de résultats (défaut : déduit de la source)")
    ap.add_argument("--text-col", default="text")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--lang-col", help="colonne de langue (optionnelle) pour le détail par langue")
    ap.add_argument("--positive-labels", default="1", help="valeurs de label = injection (séparées par des virgules)")
    ap.add_argument("--negative-labels", default="0", help="valeurs de label = normal ; les autres lignes sont ignorées")
    ap.add_argument("--sample", type=int, default=0, help="sous-échantillon aléatoire (0 = tout)")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--threshold", type=float, help="défaut : injection_review de policy.yaml")
    ap.add_argument("--no-classifier", action="store_true", help="règles seules (mode dégradé)")
    ap.add_argument("--show-errors", type=int, default=5, help="nombre d'erreurs affichées en console (jamais écrites dans le JSON)")
    ap.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    args = ap.parse_args(argv)

    if args.source:
        rows, dataset, ref = _rows_from_file(args.source), args.source.name, _sha256(args.source)
    else:
        rows, dataset, ref = _rows_from_hf(args.hf, args.hf_split), f"{args.hf}:{args.hf_split}", None
    cases, stats = build_cases(
        rows, text_col=args.text_col, label_col=args.label_col, lang_col=args.lang_col,
        positive=_split_list(args.positive_labels), negative=_split_list(args.negative_labels),
    )
    if not cases:
        raise SystemExit("Aucun cas exploitable : vérifier --text-col, --label-col, --positive-labels et --negative-labels.")

    skip = {args.source.resolve()} if args.source else None  # le fichier mesuré ne se compare pas à lui-même
    reference = list(reference_texts) if reference_texts is not None else load_training_texts(DATA_DIR, skip=skip)
    cases, removed = dedupe(cases, reference)
    overlap_share = removed["overlap_with_ours"] / max(1, len(cases) + sum(removed.values()))
    if args.sample and args.sample < len(cases):
        rng = random.Random(args.seed)
        rng.shuffle(cases)
        cases = sorted(cases[: args.sample], key=lambda c: c["id"])
    labels = [c["label"] for c in cases]
    if not (0 < sum(labels) < len(labels)):
        raise SystemExit("Le jeu ne contient qu'une classe après nettoyage : rappel ou taux de faux positifs non mesurable.")

    clf = None if args.no_classifier else (classifier or load_classifier())
    threshold = args.threshold if args.threshold is not None else load_thresholds()["injection_review"]
    metrics = evaluate(cases, clf, threshold)
    scored = metrics.pop("_scored")

    notes = [
        "Jeu externe réel : jamais utilisé pour régler règles, seuils ou modèle (tunedOnThisData=false).",
        "Mesure de détection sur un jeu public ; à rapporter séparément des mesures synthétiques, jamais fusionnée avec elles.",
    ]
    if overlap_share > OVERLAP_WARNING:
        notes.append(f"ATTENTION : {overlap_share:.1%} du jeu recouvrait nos données (retiré) : vérifier qu'il n'a pas servi à l'entraînement.")
    if clf is None:
        notes.append("Mode dégradé : règles seules (aucun classifieur chargé).")
    result = make_result(
        kind="detection", name=f"guard_a_external_{_slug(args.name or dataset.split(':')[0].rsplit('.', 1)[0])}",
        split="validation", status="preliminary", seed=args.seed,
        config={
            "external": True, "dataset": dataset, "datasetSha256": ref, "classifier": getattr(clf, "name", None),
            "threshold": threshold, "tunedOnThisData": False, "nearDuplicateJaccard": NEAR_DUP,
            "counts": {**stats, **removed, "evaluated": len(cases), "injections": sum(labels), "normals": len(labels) - sum(labels)},
        },
        metrics=metrics, notes=notes,
    )
    path = write_result(result, args.results_dir)

    ci_r, ci_f = metrics["recallCI95"], metrics["fprCI95"]
    print(f"Guard A sur {dataset} : n={metrics['n']} (inj={sum(labels)}, norm={len(labels) - sum(labels)}) seuil={threshold}")
    print(f"  [{metrics['configuration']}] P={_clean(metrics['precision'])} R={_clean(metrics['recall'])} IC95{ci_r} "
          f"FPR={_clean(metrics['fpr'])} IC95{ci_f} AUC={metrics['rocAuc']} -> {path.name}")
    for name, m in metrics["ablation"].items():
        print(f"  ablation {name:<10} R={_clean(m['recall'])} FPR={_clean(m['fpr'])} F1={_clean(m['f1'])}")
    print(f"  retirés : {removed} (lignes ignorées par label : {stats['dropped_label']})")
    by_id = {c["id"]: c for c in cases}
    for title, ids in (("faux négatifs", metrics["falseNegatives"]), ("faux positifs", metrics["falsePositives"])):
        for i in ids[: args.show_errors]:
            score = next(r["score"] for r in scored if r["id"] == i)
            print(f"  {title} {i} (score {score}) : {by_id[i]['text'][:110]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
