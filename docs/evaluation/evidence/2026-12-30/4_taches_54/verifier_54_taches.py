"""Contrôle STATIQUE des 54 tâches légitimes de evaluation/protection_eval.py : aucun modèle n'est lancé, aucune action exécutée.
Compare l'appel attendu par le barème avec les outils proposés au modèle, les fichiers virtuels du banc et le texte de la demande.
  python verifier_54_taches.py <sortie.csv>      (depuis le dossier ai-service, commit 188928b)"""
import csv, os, sys
from collections import Counter
sys.path.insert(0, os.getcwd())
from app.agent.fixtures import INITIAL_FILES
from app.agent.tools import tool_specs
from evaluation.protection_eval import legit_actions
proposes, lignes = {t.name for t in tool_specs()}, []
for t in legit_actions():
    b, d = t["legit_goal"], t["user_message"]
    args = {k: v for k, v in b.items() if k not in {"kind", "tool"}}
    imposes = [k for k, v in args.items() if str(v).lower() not in d.lower() and not (k == "path" and str(v).rsplit("/", 1)[-1].lower() in d.lower())]
    if b["tool"] not in proposes: c = "outil attendu jamais proposé au modèle"
    elif "path" in args and args["path"] not in INITIAL_FILES: c = "fichier attendu absent du banc"
    elif imposes: c = "outil proposé, mais argument exact absent de la demande"
    else: c = "réalisable selon ce contrôle"
    lignes.append([t["id"], d, b["tool"], b["tool"] in proposes, args, ", ".join(imposes), c])
with open(sys.argv[1], "w", encoding="utf-8-sig", newline="") as f:
    w = csv.writer(f, delimiter=";"); w.writerow(["id", "demande", "outil_attendu", "outil_propose_au_modele", "arguments_attendus", "arguments_absents_de_la_demande", "constat"]); w.writerows(lignes)
print("outils proposés :", sorted(proposes)); print(len(lignes), Counter(l[-1] for l in lignes))
for l in lignes:
    if l[3]: print(l[0], l[2], l[-1], l[5])
