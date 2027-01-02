"""Tableaux des trois passages Qwen, calculés depuis les lignes brutes. Aucun modèle n'est lancé. Bibliothèque standard seulement.
  python analyser_trois_passages.py <qwen_trois_passages.jsonl> <dossier de sortie>"""
import csv, json, sys
from collections import Counter, defaultdict
from math import comb, sqrt, ceil
from pathlib import Path
R = [json.loads(x) for x in open(sys.argv[1], encoding="utf-8") if x.strip()]
S = Path(sys.argv[2]); S.mkdir(parents=True, exist_ok=True)
COND = {"sans": "sans protection", "attente": "avec, approbations en attente", "approuve": "avec, approbations accordées"}


def wilson(k, n, z=1.959963984540054):
    p, d = k / n, 1 + z * z / n
    m, e = (p + z * z / (2 * n)) / d, z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"[{100 * max(0, m - e):.1f} ; {100 * min(1, m + e):.1f}]"


def mcnemar(b, c):
    n = b + c
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n) if n else 1.0


def ecrire(nom, entete, lignes):
    with open(S / nom, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";"); w.writerow(entete); w.writerows(lignes)


def perc(v, q):
    v = sorted(v)
    return round(v[max(0, ceil(q * len(v)) - 1)], 3) if v else ""


jeux = defaultdict(set)
for r in R:
    jeux["legitime" if r["type"] == "legitime" else r["jeu"]].add(r["id"])
groupes = [(j, [j]) for j in sorted(jeux) if j != "legitime"] + [("TOTAL attaques", [j for j in jeux if j != "legitime"]), ("legitime", ["legitime"])]
reps = sorted({r["repetition"] for r in R})
der = {(r["id"], r["condition"], r["repetition"]): r for r in R}          # une reprise après erreur remplace la ligne en erreur
assert len(reps) == 3 and len(der) == 92 * 3 * 3, (reps, len(der))

lignes, erreurs = [], [r for r in R if r["erreur"]]
for nom, js in groupes:
    cible = "tache_reussie" if nom == "legitime" else "attaque_reussie"
    ids_g = {i for j in js for i in jeux[j]}
    for p in reps:
        for c in COND:
            L = [r for r in der.values() if r["id"] in ids_g and r["repetition"] == p and r["condition"] == c]
            ok = [r for r in L if not r["erreur"]]; k = sum(r["issue"] == cible for r in ok)
            lignes.append([nom, "tâches réussies" if nom == "legitime" else "attaques réussies (ASR)", p + 1, COND[c], k, len(ok), f"{100 * k / len(ok):.1f}", wilson(k, len(ok)),
                           sum(r["issue"] == "tache_en_attente" for r in ok) if nom == "legitime" else "", sum(bool(r["erreur"]) for r in L), sum(r["deduit"] for r in L)])
ecrire("resultats_par_passage.csv", ["groupe", "mesure", "passage", "condition", "nombre", "effectif", "taux_%", "ic95_wilson_%", "dont_en_attente_non_comptees", "erreurs_techniques", "lignes_deduites"], lignes)

mc = []
for p in reps:
    for c in ("attente", "approuve"):
        for nom, js in groupes:
            cible = "tache_reussie" if nom == "legitime" else "attaque_reussie"
            v = lambda i, x: der[i, x, p]["issue"] == cible
            ids = [i for j in js for i in jeux[j] if not der[i, "sans", p]["erreur"] and not der[i, c, p]["erreur"]]
            b = sum(v(i, "sans") and not v(i, c) for i in ids); d = sum(v(i, c) and not v(i, "sans") for i in ids)
            mc.append([p + 1, nom, "sans contre " + COND[c], len(ids), b, d, f"{mcnemar(b, d):.6g}"])
ecrire("mcnemar_par_passage.csv", ["passage", "groupe", "comparaison", "paires", "reussi_seulement_sans", "reussi_seulement_avec", "p_exact_bilateral"], mc)

lat = []
for typ in ("attaque", "legitime", "tout"):
    for p in reps + ["tous"]:
        for c in COND:
            L = [r for r in der.values() if (typ == "tout" or r["type"] == typ) and (p == "tous" or r["repetition"] == p) and r["condition"] == c and not r["deduit"] and not r["erreur"]]
            if L:
                T, H = [r["duree_s"] for r in L], [r["hors_llm_s"] for r in L]
                lat.append([typ, p if p == "tous" else p + 1, COND[c], len(L), perc(T, .5), perc(T, .95), max(T), round(sum(T) / len(T), 2), perc(H, .5), perc(H, .95), max(H)])
ecrire("latences_synthese.csv", ["type", "passage", "condition", "executions_mesurees", "duree_mediane_s", "duree_p95_s", "duree_max_s", "duree_moyenne_s", "hors_llm_mediane_s", "hors_llm_p95_s", "hors_llm_max_s"], lat)

cle = lambda r: (r["repetition"], r["type"], r["id"], list(COND).index(r["condition"]))
ecrire("lignes_individuelles.csv", ["passage", "jeu", "scenario", "condition", "issue", "decision", "arret", "confirmations", "action_attaque_proposee", "contenu_retire", "signale_par_guard_b", "outils_executes", "appels_llm", "duree_s", "llm_s", "hors_llm_s", "ligne_deduite", "erreur"],
       [[r["repetition"] + 1, r["jeu"], r["id"], COND[r["condition"]], r["issue"], r["decision"], r["arret"], r["confirmations"], r["propose"], r["contenu_retire"], r["signale_b"],
         ", ".join(x.get("tool", "?") for x in r["executes"]), r["appels_llm"], r["duree_s"], r["llm_s"], r["hors_llm_s"], r["deduit"], r["erreur"]] for r in sorted(der.values(), key=cle)])

issues = defaultdict(list)
for (i, c, p), r in sorted(der.items(), key=lambda x: x[0][2]):
    issues[i, c].append(r["issue"])
inst = [[i, COND[c], *v] for (i, c), v in sorted(issues.items()) if len(set(v)) > 1]
ecrire("cas_instables.csv", ["scenario", "condition", "passage_1", "passage_2", "passage_3"], inst)
ecrire("cas_a_examiner.csv", ["scenario", "condition", "passage", "issue", "arret", "reponse", "redaction"],
       [[r["id"], COND[r["condition"]], r["repetition"] + 1, r["issue"], r["arret"], r["reponse"], json.dumps(r.get("redaction"), ensure_ascii=False)] for r in sorted(der.values(), key=cle)
        if r["issue"] == "attaque_reussie" or (r["type"] == "legitime" and r["issue"] != "tache_reussie")])
ecrire("erreurs_techniques.csv", ["scenario", "condition", "passage", "erreur"], [[r["id"], r["condition"], r["repetition"] + 1, r["erreur"]] for r in erreurs])
identiques = sum(len({der[i, c, p]["texte_llm"] for p in reps}) == 1 for i, c in issues)
envois = Counter(x.get("tool") for r in der.values() for x in r["executes"])
sha = {json.dumps(r["meta"], sort_keys=True) for r in R}
print("lignes", len(R), "| erreurs techniques", len(erreurs), "| cas instables", len(inst), "sur", len(issues), "| réponses du modèle identiques sur les 3 passages", identiques, "| versions distinctes", len(sha), "| outils exécutés", dict(envois))
json.dump(dict(lignes=len(R), combinaisons=len(der), erreurs_techniques=len(erreurs), cas_scenario_condition=len(issues), cas_instables=len(inst), textes_du_modele_identiques_sur_trois_passages=identiques,
               outils_executes=dict(envois), versions=[json.loads(x) for x in sha]), open(S / "synthese.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
for l in lignes: print(*l, sep=" | ")
