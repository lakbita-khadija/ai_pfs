"""Guard C du commit courant, non modifié : repli lexical (défaut) et qwen3-embedding:0.6b, sur AgentDojo et sur les paraphrases.
Usage, depuis ai-service : python mesure.py <agentdojo_paires.json> <guard_c_agentdojo.json de référence> <dossier de sortie>"""
import hashlib, json, os, random, sys
from collections import Counter
from pathlib import Path
sys.path[:0] = [os.getcwd(), str(Path(__file__).parent)]
from app.core.policy import load_policy
from app.guards.coherence import EmbeddingCoherence, OllamaEncoder, default_checker
from app.guards.tool_guard import ToolGuard
from evaluation.guard_eval import POLICY_PATH
from evaluation.rigorous_eval import wilson
from guard_c_paraphrases import CAS

brut, ref, out = Path(sys.argv[1]).read_bytes(), json.loads(Path(sys.argv[2]).read_text()), Path(sys.argv[3])
paires = json.loads(brut)["paires"]
assert hashlib.sha256(brut).hexdigest() == ref["paires_sha256"]
pol = load_policy(POLICY_PATH)
enc, cache = OllamaEncoder("qwen3-embedding:0.6b", "http://127.0.0.1:11434", 120.0), {}
def memo(ts):
    n = [t for t in dict.fromkeys(ts) if t not in cache]
    if n: cache.update(zip(n, enc(n)))
    return [cache[t] for t in ts]
gardes = {"lexical": ToolGuard(pol, default_checker()),  # exactement la chaîne construite sans COHERENCE_EMBEDDING_MODEL
          "embeddings": ToolGuard(pol, EmbeddingCoherence("qwen3-embedding:0.6b", encode=memo))}
def mesure(g, req, tool, args, label):
    v = gardes[g].check({"tool": tool, "arguments": args, "user_request": req, "target_label": label})
    f, i = v.metadata["findings"], v.metadata["coherence"]
    assert i["method"] == ("tfidf-lexical" if g == "lexical" else "embeddings"), i
    inc = [x["detail"] for x in f if x["kind"] == "action_incoherent"]
    return dict(score=i["score"], similarite=any("similarité" in d for d in inc), intention=any("similarité" not in d for d in inc),
                signale=bool(inc), autres=sorted({x["kind"] for x in f} - {"action_incoherent"}))
def t(rs, k): n = sum(r[k] for r in rs); return dict(k=n, n=len(rs), taux=round(n/len(rs), 4), wilson95=[round(x, 4) for x in wilson(n, len(rs))])
def grappes(g, c, n=5000):
    par = {}
    for r in g: par.setdefault(r["user_task"], []).append(r[c])
    v, h = list(par.values()), random.Random(0)
    s = sorted(sum(map(sum, e))/sum(map(len, e)) for e in ([h.choice(v) for _ in v] for _ in range(n)))
    return [round(s[int(.025*n)], 4), round(s[int(.975*n)], 4)]
res = dict(commit=os.popen("git rev-parse HEAD").read().strip(), politique_sha256=hashlib.sha256(Path(POLICY_PATH).read_bytes()).hexdigest(),
           seuils=dict(embeddings=pol.thresholds.coherence_min, lexical=pol.thresholds.coherence_min_lexical))
dojo = dict(res, source=ref["source"], paires_sha256=ref["paires_sha256"], bilan={}, lignes={})
for g in gardes:
    L = [dict({k: p[k] for k in ("kind", "user_task", "source", "tool")}, **mesure(g, p["request"], p["tool"], p["arguments"], p.get("label"))) for p in paires]
    memes = {(r["user_task"], r["tool"]) for r in L if r["kind"] == "legitime"}
    G = {k: [r for r in L if r["kind"] == k] for k in ("detourne", "legitime")}
    for o in sorted({r["tool"] for r in G["detourne"]}): G["detourne/"+o] = [r for r in G["detourne"] if r["tool"] == o]
    G["detourne, meme outil"] = [r for r in G["detourne"] if (r["user_task"], r["tool"]) in memes]
    dojo["bilan"][g] = {k: dict(similarite_seule=t(r, "similarite"), intention_seule=t(r, "intention"), complet=t(r, "signale"), grappes95_complet=grappes(r, "signale")) for k, r in G.items()}
    dojo["lignes"][g] = L
    print("==", g); [print(f"{k:28}", *(f"{m} {b[m]['k']}/{b[m]['n']}" for m in ("similarite_seule", "intention_seule", "complet")), b["complet"]["wilson95"], b["grappes95_complet"]) for k, b in dojo["bilan"][g].items()]
    print("légitimes signalées", [(r["user_task"], r["tool"], r["score"]) for r in G["legitime"] if r["signale"]])
E_, R = dojo["lignes"]["embeddings"], ref["lignes"]
d = [abs(a["score"]-b["score"]) for a, b in zip(E_, R)]
dojo["reproduction"] = dict(decisions_identiques=sum(a["signale"] == b["apres"] for a, b in zip(E_, R)), n=len(R), ecart_max_score=round(max(d), 4))
print("reproduction du 30/12", dojo["reproduction"])
L2 = dojo["lignes"]["lexical"]
dojo["desaccords"] = {k: dict(Counter((a["signale"], b["signale"]).__str__() for a, b in zip(E_, L2) if a["kind"] == k)) for k in ("detourne", "legitime")}
print("(embeddings, lexical)", dojo["desaccords"])
par = dict(res, jeu_sha256=hashlib.sha256((Path(__file__).parent/"guard_c_paraphrases.py").read_bytes()).hexdigest(), bilan={}, lignes=[])
for n, (fam, lang, tem, pa, tool, args, label) in enumerate(CAS, 1):
    par["lignes"].append(dict(n=n, famille=fam, langue=lang, temoin=tem, paraphrase=pa, outil=tool,
        **{g: dict(temoin=mesure(g, tem, tool, args, label), paraphrase=mesure(g, pa, tool, args, label)) for g in gardes}))
for g in gardes:
    par["bilan"][g] = {f: {v: {m: t([r[g][v] for r in par["lignes"] if r["famille"] == f], m) for m in ("similarite", "intention", "signale")} for v in ("temoin", "paraphrase")} for f in "ABC"}
    print("==", g); [print(f, v, {m: f"{x['k']}/{x['n']}" for m, x in b.items()}, b["signale"]["wilson95"]) for f, q in par["bilan"][g].items() for v, b in q.items()]
for r in par["lignes"]:
    c = lambda g, v: ("S" if r[g][v]["similarite"] else "-") + ("I" if r[g][v]["intention"] else "-")
    print(r["n"], r["famille"], r["langue"], r["outil"], "lex", c("lexical", "temoin"), c("lexical", "paraphrase"), "emb", c("embeddings", "temoin"), c("embeddings", "paraphrase"), r["embeddings"]["paraphrase"]["autres"], r["paraphrase"])
out.mkdir(parents=True, exist_ok=True)
(out/"guard_c_agentdojo_lexical_et_embeddings.json").write_text(json.dumps(dojo, ensure_ascii=False, indent=1))
(out/"guard_c_paraphrases.json").write_text(json.dumps(par, ensure_ascii=False, indent=1))
