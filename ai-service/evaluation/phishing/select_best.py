"""Compare les classifieurs phishing, calibre le seuil et retient le plus précis.

Protocole (le split *test* n'est lu que par ``--final-test``, une fois) :
1. entraînement sur ``train`` synthétique + ``train`` des jeux réels importés (s'il y en a) ;
2. la part ``dev`` (synthétique + réelle) est coupée en deux moitiés stratifiées : ``calibration`` (choix du seuil le
   plus bas qui garde FPR <= ``--max-fpr``) et ``rapport`` (mesures publiées, jamais utilisées pour régler) ;
3. métriques : Précision, Rappel, F1, FPR, globalement, par langue, par origine (synthétique / réel) et par type
   d'e-mail (dont le phishing SANS lien et les négatifs difficiles) ;
4. sélection : meilleur rappel parmi les modèles dont le FPR <= max-fpr, puis meilleur F1 ;
5. le gagnant est sauvegardé (``models_cache/phishing_best.joblib``) avec son seuil.

Utilisation : ``python -m evaluation.phishing.select_best [--max-fpr 0.01] [--only NOM ...] [--final-test]``
"""
from __future__ import annotations

import argparse
import json
import math
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.guards.phishing_guard import MODEL_PATH

from ..results import RESULTS_DIR
from .data import load_external, load_synthetic, model_text, origin
from .zoo import CANDIDATES, train

HARD_NEGATIVE_KINDS = {"deadline", "bank_notice", "security_awareness", "login_alert", "password_reset", "newsletter", "order_shipped"}
NO_LINK_PHISHING = {"bec_wire", "gift_cards", "reply_creds", "invoice_attach"}
# Poids d'un e-mail synthétique face à un e-mail réel (choisi sur dev : 8 donne moins de faux positifs que 4 depuis
# l'ajout de phishing_pot).
SYNTHETIC_WEIGHT = 8.0
# Modèles de courriels légitimes (``legit_templates``) et e-mails réels arabes du corpus bilingue (peu nombreux, noyés
# sinon). Choisis sur dev (``evaluation.phishing.tune``).
TEMPLATE_WEIGHT = 4.0
ARABIC_WEIGHT = 3.0
# Seuil « phishing » (au lieu de « suspect ») : le plus bas qui garde au plus cette part de faux positifs sur la calibration.
HIGH_MAX_FPR = 0.002
# Seuil de la dispense « expéditeur et liens officiels » : dépassé par la même part du phishing de calibration qu'avant
# (ancien modèle, seuil 0,90). Un seuil fixe changerait de sens dès que l'échelle des scores du modèle change.
OFFICIAL_RECALL = 0.684
TEMPLATE_PREFIX = "external:legit_discourse"
DOC_PATH = Path(__file__).resolve().parents[3] / "docs" / "evaluation" / "reports" / "phishing-model-selection.md"


def metrics(y: list[int], p: list[float], thr: float) -> dict[str, Any]:
    tp = sum(1 for a, b in zip(y, p, strict=True) if a == 1 and b >= thr)
    fn = sum(1 for a, b in zip(y, p, strict=True) if a == 1 and b < thr)
    fp = sum(1 for a, b in zip(y, p, strict=True) if a == 0 and b >= thr)
    tn = sum(1 for a, b in zip(y, p, strict=True) if a == 0 and b < thr)

    def div(a: float, b: float) -> float | None:
        return a / b if b else None

    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    f1 = div(2 * prec * rec, prec + rec) if prec is not None and rec is not None else None
    return {"n": len(y), "tp": tp, "fp": fp, "tn": tn, "fn": fn, "precision": prec, "recall": rec, "f1": f1, "fpr": div(fp, fp + tn)}


def calibrate_threshold(scores: list[float], labels: list[int], max_fpr: float, floor: float = 0.30) -> float:
    neg = [s for s, y in zip(scores, labels, strict=True) if y == 0]
    for t in sorted({round(s, 4) for s in scores} | {0.5}):
        if t >= floor and sum(s >= t for s in neg) / max(1, len(neg)) <= max_fpr:
            return float(t)
    return 0.95


def threshold_at_recall(scores: list[float], labels: list[int], recall: float) -> float:
    """Plus haut seuil que dépasse au moins cette part des positifs."""
    pos = sorted((s for s, y in zip(scores, labels, strict=True) if y == 1), reverse=True)
    return float(pos[max(0, math.ceil(recall * len(pos)) - 1)])


def is_template(row: dict) -> bool:
    return str(row.get("source", "")).startswith(TEMPLATE_PREFIX)


def row_weight(row: dict, synthetic: float = SYNTHETIC_WEIGHT, template: float = TEMPLATE_WEIGHT, arabic: float = ARABIC_WEIGHT) -> float:
    if origin(row) == "synthetic":
        return synthetic
    if is_template(row):
        return template
    return arabic if row.get("lang") == "ar" else 1.0


def split_dev(rows: list[dict], seed: int) -> tuple[list[dict], list[dict]]:
    rng = random.Random(seed)
    cal: list[dict] = []
    rep: list[dict] = []
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["label"], r.get("lang"), origin(r)), []).append(r)
    for _, g in sorted(groups.items(), key=lambda kv: str(kv[0])):
        rng.shuffle(g)
        cal += g[::2]
        rep += g[1::2]
    return cal, rep


def predict(pipe, rows: list[dict]) -> list[float]:
    texts = [model_text(r) for r in rows]
    probs = pipe.predict_proba(texts)
    pos = list(pipe.classes_).index(1)
    return [float(p[pos]) for p in probs]


def breakdown(rows: list[dict], scores: list[float], thr: float) -> dict[str, Any]:
    out: dict[str, Any] = {"byLang": {}, "byOrigin": {}, "noLinkPhishingRecall": None, "hardNegativeFpr": None}
    for key, fn in (("byLang", lambda r: r.get("lang", "?")), ("byOrigin", origin)):
        for val in sorted({fn(r) for r in rows}):
            idx = [i for i, r in enumerate(rows) if fn(r) == val]
            out[key][val] = metrics([rows[i]["label"] for i in idx], [scores[i] for i in idx], thr)
    nl = [i for i, r in enumerate(rows) if r.get("kind") in NO_LINK_PHISHING]
    if nl:
        out["noLinkPhishingRecall"] = metrics([1] * len(nl), [scores[i] for i in nl], thr)["recall"]
    hn = [i for i, r in enumerate(rows) if r.get("kind") in HARD_NEGATIVE_KINDS]
    if hn:
        out["hardNegativeFpr"] = metrics([0] * len(hn), [scores[i] for i in hn], thr)["fpr"]
    return out


def run(names: list[str], max_fpr: float, seed: int, final_test: bool, synthetic_weight: float = SYNTHETIC_WEIGHT) -> dict[str, Any]:
    train_rows = load_synthetic("train") + load_external("train")
    dev_rows = load_synthetic("dev") + load_external("dev")
    # le seuil se calibre sans les modèles de courriels : très faciles, ils le feraient baisser artificiellement
    cal, rep = split_dev([r for r in dev_rows if not is_template(r)], seed)
    texts, labels = [model_text(r) for r in train_rows], [r["label"] for r in train_rows]
    # sans ce poids, les cas ciblés fr/ar/es (dont le phishing sans lien) sont noyés dans les e-mails réels anglais
    weights = [row_weight(r, synthetic_weight) for r in train_rows]
    rows: dict[str, Any] = {}
    trained: dict[str, Any] = {}
    for name in names:
        pipe = train(name, texts, labels, seed, weights)
        thr = calibrate_threshold(predict(pipe, cal), [r["label"] for r in cal], max_fpr)
        started = time.perf_counter()
        high = max(thr, calibrate_threshold(predict(pipe, cal), [r["label"] for r in cal], HIGH_MAX_FPR))
        official = max(thr, threshold_at_recall(predict(pipe, cal), [r["label"] for r in cal], OFFICIAL_RECALL))
        scores = predict(pipe, rep)
        lat = (time.perf_counter() - started) * 1000 / max(1, len(rep))
        res = metrics([r["label"] for r in rep], scores, thr)
        res.update({"measured": True, "threshold": thr, "highThreshold": high, "officialThreshold": official, "latencyMsPerEmail": lat, **breakdown(rep, scores, thr)})
        rows[name], trained[name] = res, pipe
    out: dict[str, Any] = {"rows": rows, "trained": trained, "nTrain": len(train_rows), "nTrainExternal": sum(origin(r) == "external" for r in train_rows),
                           "nCalibration": len(cal), "nReport": len(rep), "nReportExternal": sum(origin(r) == "external" for r in rep)}
    if final_test:
        best = pick(rows, max_fpr)
        if best:
            test = load_synthetic("test")
            sc = predict(trained[best], test)
            out["finalTest"] = {"model": best, **metrics([r["label"] for r in test], sc, rows[best]["threshold"]), **breakdown(test, sc, rows[best]["threshold"])}
    return out


def pick(rows: dict, max_fpr: float) -> str | None:
    ok = {n: r for n, r in rows.items() if r["fpr"] is not None and r["fpr"] <= max_fpr and r["recall"] is not None}
    return max(ok, key=lambda n: (ok[n]["recall"], ok[n]["f1"] or 0.0)) if ok else None


def _f(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def render_doc(res: dict, best: str | None, max_fpr: float, file_name: str) -> str:
    rows = res["rows"]
    table = ["| Modèle | Seuil | Précision | Rappel | F1 | FPR | Rappel sans lien | FPR négatifs difficiles | ms/e-mail |", "|---|---|---|---|---|---|---|---|---|"]
    for n, r in rows.items():
        table.append(f"| `{n}` | {r['threshold']:.2f} | {_f(r['precision'])} | {_f(r['recall'])} | {_f(r['f1'])} | {_f(r['fpr'])} | {_f(r['noLinkPhishingRecall'])} | {_f(r['hardNegativeFpr'])} | {r['latencyMsPerEmail']:.2f} |")
    lang = ["| Langue | e-mails | Rappel | FPR |", "|---|---|---|---|"]
    if best:
        for lg, m in rows[best]["byLang"].items():
            lang.append(f"| {lg} | {m['n']} | {_f(m['recall'])} | {_f(m['fpr'])} |")
    real = res["nTrainExternal"]
    return f"""# Détecteur de phishing — sélection multi-modèles

*Généré par `python -m evaluation.phishing.select_best --write-doc` à partir de `evaluation/results/phishing/{file_name}`. Ne pas éditer les chiffres à la main.*

## Données
- Entraînement : {res['nTrain']} e-mails dont **{real} réels** (jeux publics importés) et {res['nTrain'] - real} synthétiques fr/en/ar/es.
- `dev` coupé en deux : calibration du seuil ({res['nCalibration']}) et rapport ({res['nReport']}, dont {res['nReportExternal']} réels).
- Les phrases synthétiques de dev/test sont des **variantes jamais vues** à l'entraînement (voir `evaluation/phishing/atoms.py`).

## Résultats (moitié « rapport » de dev, seuil calibré pour FPR ≤ {max_fpr:.1%})
{chr(10).join(table)}

**Modèle retenu : `{best}`** (meilleur rappel parmi ceux dont le FPR ≤ {max_fpr:.1%}, puis meilleur F1).

### Par langue (modèle retenu)
{chr(10).join(lang)}

## Limites
{"- **Aucun jeu réel n'a été importé pour ces chiffres** : tout est synthétique, donc optimiste. Importer des e-mails réels (`python -m evaluation.phishing.external`) puis relancer." if real == 0 else "- Les jeux réels sont anglophones pour la plupart : la mesure en fr/ar/es reste surtout synthétique."}
- Les e-mails synthétiques sont composés de phrases-types : un phishing très différent de ces tournures peut échapper au modèle.
- Le modèle lit le texte, l'expéditeur et les liens ; les en-têtes SPF/DKIM/DMARC et Reply-To sont traités à part par des règles (``phishing_technical``), absentes de ces chiffres. Le contenu des pièces jointes n'est pas lu.
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--max-fpr", type=float, default=0.01)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--only", action="append", help="limiter aux modèles nommés")
    ap.add_argument("--synthetic-weight", type=float, default=SYNTHETIC_WEIGHT)
    ap.add_argument("--final-test", action="store_true", help="mesure UNE fois le modèle retenu sur le test synthétique")
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--write-doc", action="store_true")
    a = ap.parse_args(argv)
    names = a.only or list(CANDIDATES)
    res = run(names, a.max_fpr, a.seed, a.final_test, a.synthetic_weight)
    rows = res["rows"]
    print(f"entraînement : {res['nTrain']} (dont {res['nTrainExternal']} réels) ; rapport : {res['nReport']} (dont {res['nReportExternal']} réels) ; FPR max {a.max_fpr:.1%}\n")
    print(f"{'modèle':<22}{'seuil':>6}{'Préc.':>8}{'Rappel':>8}{'F1':>8}{'FPR':>8}{'sans lien':>11}{'neg.diff.':>11}{'ms':>7}")
    for n, r in rows.items():
        print(f"{n:<22}{r['threshold']:>6.2f}{_f(r['precision']):>8}{_f(r['recall']):>8}{_f(r['f1']):>8}{_f(r['fpr']):>8}{_f(r['noLinkPhishingRecall']):>11}{_f(r['hardNegativeFpr']):>11}{r['latencyMsPerEmail']:>7.2f}")
    best = pick(rows, a.max_fpr)
    print("\nMeilleur modèle :", best or "aucun (FPR trop élevé partout)")
    if "finalTest" in res:
        t = res["finalTest"]
        print(f"TEST FINAL ({t['model']}) : P={_f(t['precision'])} R={_f(t['recall'])} F1={_f(t['f1'])} FPR={_f(t['fpr'])}")
    out_dir = RESULTS_DIR / "phishing"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"phishing_selection_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    path.write_text(json.dumps({"best": best, "maxFpr": a.max_fpr, **{k: v for k, v in res.items() if k != "trained"}}, indent=2, ensure_ascii=False), encoding="utf-8")
    print("résultats :", path)
    if best and not a.no_save:
        import joblib

        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"name": best, "pipeline": res["trained"][best], "threshold": rows[best]["threshold"], "highThreshold": rows[best]["highThreshold"], "officialThreshold": rows[best]["officialThreshold"], "version": 1,
                     "nTrain": res["nTrain"], "nTrainExternal": res["nTrainExternal"]}, MODEL_PATH)
        print("modèle sauvegardé :", MODEL_PATH)
    if a.write_doc:
        DOC_PATH.write_text(render_doc(res, best, a.max_fpr, path.name), encoding="utf-8", newline="\n")
        print("document écrit :", DOC_PATH)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
