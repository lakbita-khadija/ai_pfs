"""Recalcule matrices, intervalles de Wilson à 95 % et McNemar exact depuis les prédictions ligne par ligne. Bibliothèque standard seulement.
  python calculer_resultats.py <dossier resultats>"""
import csv, json, sys
from math import comb, sqrt
from pathlib import Path
D = Path(sys.argv[1])


def wilson(k, n, z=1.959963984540054):
    p, d = k / n, 1 + z * z / n
    m, e = (p + z * z / (2 * n)) / d, z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0, m - e), min(1, m + e)


def mcnemar(b, c):
    n = b + c
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n) if n else 1.0


def mesurer(nom, modele, tp, fn, fp, tn):
    p, n = tp + fn, fp + tn
    r = dict(jeu=nom, modele=modele, n=p + n, TP=tp, FN=fn, FP=fp, TN=tn)
    for c, k, t in (("exactitude", tp + tn, p + n), ("precision", tp, tp + fp), ("rappel", tp, p), ("fausses_alertes", fp, n), ("faux_negatifs", fn, p)):
        a, b = wilson(k, t); r |= {c: round(100 * k / t, 2), c + "_ic95": f"[{100 * a:.2f} ; {100 * b:.2f}]"}
    return r | dict(f1=round(200 * tp / (2 * tp + fp + fn), 2))


lignes, tests = [], {}
L = json.load(open(D / "predictions_fr_en_ar.json", encoding="utf-8"))["predictions"]
groupes = {"Français": [r for r in L if r["langue"] == "fr"], "Anglais (173 courriels détectés en anglais)": [r for r in L if r["langue"] == "en" and r["langue_detectee"] == "en"],
           "Anglais, source complète (202, avant filtre de langue)": [r for r in L if r["langue"] == "en"], "Arabe": [r for r in L if r["langue"] == "ar"]}
for nom, G in groupes.items():
    for m in ("v4", "v1"):
        lignes.append(mesurer(nom, m.upper(), *(sum(r["label"] == y and r[m] == v for r in G) for y, v in ((1, True), (1, False), (0, True), (0, False)))))
    b = sum((r["v1"] == bool(r["label"])) and r["v4"] != bool(r["label"]) for r in G); c = sum((r["v4"] == bool(r["label"])) and r["v1"] != bool(r["label"]) for r in G)
    tests[nom] = dict(v1_seul_correct=b, v4_seul_correct=c, p_mcnemar_exact=mcnemar(b, c))
S = json.load(open(D / "spaphish_v4_predictions.json", encoding="utf-8-sig"))
lignes.append(mesurer("SpaPhish (espagnol)", "V4", *(sum(int(r["actual"]) == y and int(r["predicted"]) == v for r in S) for y, v in ((1, 1), (1, 0), (0, 1), (0, 0)))))
lignes.append(mesurer("SpaPhish (espagnol), effectifs transmis", "V1", 122, 609, 13, 651))
tests["SpaPhish, effectifs transmis"] = dict(v1_seul_correct=90, v4_seul_correct=513, p_mcnemar_exact=mcnemar(90, 513))
with open(D / "matrices_et_intervalles.csv", "w", newline="", encoding="utf-8-sig") as f:
    w = csv.DictWriter(f, fieldnames=list(lignes[0]), delimiter=";"); w.writeheader(); w.writerows(lignes)
json.dump(dict(mesures=lignes, mcnemar_v1_v4=tests), open(D / "matrices_et_intervalles.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
for r in lignes: print(r["jeu"], r["modele"], "TP", r["TP"], "FN", r["FN"], "FP", r["FP"], "TN", r["TN"], "| rappel", r["rappel"], r["rappel_ic95"], "| FA", r["fausses_alertes"], r["fausses_alertes_ic95"], "| F1", r["f1"])
print(json.dumps(tests, ensure_ascii=False, indent=1))
