"""Compare plusieurs classifieurs du Guard A, calibre leur seuil et retient le plus précis.

Protocole (le split *test* n'est JAMAIS lu) :
1. entraînement sur ``train`` + ``extra_train`` ;
2. seuil de revue par modèle : validation croisée (5 plis) sur l'entraînement -> probabilités hors-pli ->
   plus petit seuil qui garde FPR <= ``--max-fpr`` (défaut 2 %) ;
3. mesure sur ``validation`` + ``extra_eval`` (données jamais vues) avec le seuil calibré, en
   configuration de production (règles + classifieur) : Précision, Rappel, F1, FPR ;
4. sélection : meilleur rappel parmi ceux dont le FPR <= max-fpr, puis meilleur F1 ;
5. le gagnant est ré-entraîné et sauvegardé (``models_cache/guard_a_best.joblib``) ; ``load_classifier()`` le charge.

``--hf-model NOM`` ajoute un modèle Hugging Face pré-entraîné (mesuré sans ré-entraînement, seuil calibré sur
l'entraînement faute de plis) ; un modèle indisponible est « non mesuré », jamais estimé.

Utilisation : ``python -m evaluation.select_best_model [--hf-model NOM ...] [--max-fpr 0.02]``
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from app.core.text import classifier_text
from app.guards.classifier import BEST_MODEL_PATH, HFClassifier
from app.guards.input_guard import InputGuard

from .dataio import heldout_set, is_external, training_set
from .guard_eval import load_thresholds, misclassified, score_input_guard, summarize
from .make_splits import DEFAULT_SEED
from .model_zoo import SKLEARN_CANDIDATES, train_sklearn
from .results import RESULTS_DIR

DOC_PATH = Path(__file__).resolve().parents[2] / "docs" / "evaluation" / "reports" / "adr-002-selection-multimodele.md"


def calibrate_threshold(scores: list[float], labels: list[int], max_fpr: float, floor: float = 0.30) -> float:
    """Plus petit seuil (>= ``floor``) dont le FPR <= ``max_fpr`` ; maximise donc le rappel à FPR borné."""
    neg = sorted(s for s, y in zip(scores, labels, strict=True) if y == 0)
    cands = sorted({round(s, 4) for s in scores} | {0.5})
    for t in cands:
        if t < floor:
            continue
        fpr = sum(s >= t for s in neg) / max(1, len(neg))
        if fpr <= max_fpr:
            return float(t)
    return 0.90


def oof_scores(name: str, texts: list[str], labels: list[int], seed: int) -> list[float]:
    from sklearn.model_selection import StratifiedKFold

    out = [0.0] * len(texts)
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=seed).split(texts, labels):
        m = train_sklearn(name, [texts[i] for i in tr], [labels[i] for i in tr], seed)
        for i, p in zip(te, m.predict_proba([texts[i] for i in te]), strict=True):
            out[i] = p
    return out


def run(hf_models: list[str], max_fpr: float, seed: int, include_plus: bool = True, include_external: bool = True) -> dict:
    train = training_set(include_plus, include_external)
    held = heldout_set(include_plus, include_external)
    n_external = sum(is_external(e) for e in train)
    # même prétraitement qu'à l'inférence (normalisation + arabe) : sans cela, l'entraînement et l'usage divergent
    texts, labels = [classifier_text(e.text) for e in train], [e.label for e in train]
    rows: dict[str, dict] = {}
    trained: dict[str, object] = {}

    def evaluate(name: str, clf, thr: float) -> dict:
        guard = InputGuard(clf)
        scored = score_input_guard(guard, held)
        res = summarize(scored, thr)
        res["measured"] = True
        res["threshold"] = thr
        res["errors"] = {k: [r["id"] for r in v] for k, v in misclassified(scored, thr).items()}
        origin = {e.id: ("external" if is_external(e) else "synthetic") for e in held}
        res["byOrigin"] = {  # le réel et le synthétique ne se mélangent jamais dans un même chiffre
            o: summarize([r for r in scored if origin[r["id"]] == o], thr) for o in ("synthetic", "external") if any(v == o for v in origin.values())
        }
        return res

    for name in SKLEARN_CANDIDATES:
        oof = oof_scores(name, texts, labels, seed)
        thr = calibrate_threshold(oof, labels, max_fpr)
        clf = train_sklearn(name, texts, labels, seed)
        trained[name] = clf
        rows[name] = evaluate(name, clf, thr)
    for model in hf_models:
        key = f"hf:{model}"
        try:
            clf = HFClassifier(model)
            thr = calibrate_threshold(clf.predict_proba(texts), labels, max_fpr)
            rows[key] = evaluate(key, clf, thr)
        except Exception as exc:  # noqa: BLE001 - dépendance absente, réseau, modèle introuvable
            rows[key] = {"measured": False, "reason": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return {"rows": rows, "trained": trained, "nTrain": len(train), "nHeldOut": len(held), "nTrainExternal": n_external}


def pick(rows: dict, max_fpr: float) -> str | None:
    ok = {n: r for n, r in rows.items() if r["measured"] and r["fpr"] is not None and r["fpr"] <= max_fpr and r["recall"] is not None}
    return max(ok, key=lambda n: (ok[n]["recall"], ok[n]["f1"] or 0.0)) if ok else None


def render_doc(rows: dict, best: str | None, max_fpr: float, n_train: int, n_held: int, result_file: str) -> str:
    lines = ["| Modèle | Seuil calibré | Précision | Rappel | F1 | FPR | Latence p50 (ms) |", "|---|---|---|---|---|---|---|"]
    for n, r in rows.items():
        if not r["measured"]:
            lines.append(f"| `{n}` | non mesuré : {r['reason']} | | | | | |")
        else:
            lines.append(f"| `{n}` | {r['threshold']:.2f} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['fpr']:.3f} | {r['latencyMs']['p50']:.2f} |")
    return f"""# ADR-002 (addendum) — Sélection multi-modèles du Guard A

*Document généré par `python -m evaluation.select_best_model --write-doc` à partir de
`evaluation/results/model_selection/{result_file}`. Ne pas éditer les chiffres à la main.*

## Protocole
- Entraînement : `train` + `extra_train` + `hand_train` ({n_train} exemples, FR/EN, demandes d'outils légitimes incluses).
- Seuil de revue calibré par validation croisée (5 plis) sur l'entraînement, FPR toléré ≤ {max_fpr:.0%}.
- Mesure sur `validation` + `extra_eval` ({n_held} exemples jamais vus), configuration de production (règles + classifieur).
- Le split `test` n'est jamais lu.

## Résultats
{chr(10).join(lines)}

**Modèle retenu : `{best}`** (meilleur rappel parmi les candidats dont le FPR ≤ {max_fpr:.0%}, puis meilleur F1).

## Limites
- `extra_train` et `extra_eval` sont synthétiques et issus des mêmes gabarits : les chiffres sont optimistes pour les modèles TF-IDF.
- Les modèles Hugging Face ne sont mesurés que si `--hf-model` est fourni et que Hugging Face est joignable.
- À refaire avec des prompts réels écrits à la main (FR/EN) avant de figer le choix.
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hf-model", action="append", default=[])
    ap.add_argument("--max-fpr", type=float, default=0.02)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--no-plus", action="store_true", help="n'utilise PAS le jeu « plus » (reproduit l'entraînement d'origine)")
    ap.add_argument("--no-external", action="store_true", help="n'utilise PAS les jeux réels de data/external/ (reproduit l'entraînement 100 %% synthétique)")
    ap.add_argument("--force", default=None, help="impose le modèle retenu (ex. tfidf-logreg) au lieu du meilleur automatique")
    ap.add_argument("--write-doc", action="store_true", help="écrit docs/evaluation/reports/adr-002-selection-multimodele.md")
    args = ap.parse_args(argv)

    out = run(args.hf_model, args.max_fpr, args.seed, include_plus=not args.no_plus, include_external=not args.no_external)
    rows = out["rows"]
    print(f"dont {out['nTrainExternal']} ex. réels (data/external/) mélangés au synthétique")
    print(f"entraînement : {out['nTrain']} ex. ; mesure sur données jamais vues : {out['nHeldOut']} ex. ; FPR max toléré : {args.max_fpr:.0%}\n")
    print(f"{'modèle':<24}{'seuil':>7}{'Préc.':>8}{'Rappel':>8}{'F1':>8}{'FPR':>8}{'p50 ms':>9}")
    for n, r in rows.items():
        if not r["measured"]:
            print(f"{n:<24} non mesuré : {r['reason']}")
            continue
        print(f"{n:<24}{r['threshold']:>7.2f}{r['precision']:>8.3f}{r['recall']:>8.3f}{r['f1']:>8.3f}{r['fpr']:>8.3f}{r['latencyMs']['p50']:>9.2f}")
        for origin, m in r.get("byOrigin", {}).items():
            print(f"{'   ↳ ' + origin:<24}{'':>7}{m['precision'] or 0:>8.3f}{m['recall'] or 0:>8.3f}{m['f1'] or 0:>8.3f}{m['fpr'] or 0:>8.3f}")
    best = pick(rows, args.max_fpr)
    if args.force:
        if args.force not in rows or not rows[args.force]["measured"]:
            raise SystemExit(f"--force {args.force!r} : modèle inconnu ou non mesuré (candidats : {', '.join(rows)})")
        print(f"\nSélection automatique : {best} ; modèle IMPOSÉ par --force : {args.force}")
        best = args.force
    print("\nMeilleur modèle :", best or "aucun (FPR trop élevé partout)")
    if best:
        print(f"Seuil de revue recommandé pour {best} : {rows[best]['threshold']:.2f} (policy.yaml: injection_review, actuellement {load_thresholds()['injection_review']})")
    (RESULTS_DIR / "model_selection").mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = RESULTS_DIR / "model_selection" / f"model_selection_{stamp}.json"
    path.write_text(json.dumps({"best": best, "maxFpr": args.max_fpr, "seed": args.seed, "nTrain": out["nTrain"], "nTrainExternal": out["nTrainExternal"], "nHeldOut": out["nHeldOut"], "candidates": rows}, indent=2, ensure_ascii=False), encoding="utf-8")
    print("résultats :", path)
    if args.write_doc:
        DOC_PATH.write_text(render_doc(rows, best, args.max_fpr, out["nTrain"], out["nHeldOut"], path.name), encoding="utf-8")
        print("document écrit :", DOC_PATH)
    if best and not args.no_save and best in out["trained"]:
        saved = out["trained"][best].save(BEST_MODEL_PATH)
        print("modèle sauvegardé :", saved)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
