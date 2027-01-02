"""Test externe du détecteur V4 (et V1) en français, anglais et arabe. Sujet et corps seulement, comme pour SpaPhish. Aucun réglage.
  python phishing_trois_langues.py preparer <dossier des sources> <jeu.jsonl> <dépôt ai-service>
  python phishing_trois_langues.py evaluer <jeu.jsonl> <sortie.json>      (depuis le dossier du service IA)
Sources à cloner dans le dossier : DataPhish/PhishFuzzer, Chloeyixin/french-phishing-corpus, cbassono/Bachris-Phishing-Dataset-Documentation,
joryomaira/phishing-dataset-arabic-GP ; sicurre.csv = Mikolinton/sicurre-french-emails (Hugging Face)."""
import csv, hashlib, json, os, random, re, sys, time
from pathlib import Path
csv.field_size_limit(10 ** 9)
cle = lambda s, b: hashlib.sha256(re.sub(r"\W+", " ", (s + " " + b).lower()).strip().encode()).hexdigest()


def preparer(src, sortie, depot):
    R, h = [], random.Random(42)
    lire = lambda p: list(csv.DictReader(open(src / p, encoding="utf-8-sig")))
    def objet(t):
        t = re.sub(r"(?im)^\s*(?:de|from|expéditeur)\s*:.*$\n?", "", t)            # expéditeur retiré : seuls sujet et corps sont mesurés
        m = re.search(r"(?im)^\s*(?:objet|sujet)\s*:\s*(.*)$", t)
        return (m.group(1).strip(), (t[:m.start()] + t[m.end():]).strip()) if m else ("", t.strip())
    for x in json.load(open(src / "PhishFuzzer/PhishFuzzer_emails_original_seed_v1.json", encoding="utf-8")):
        if x["Source"] == "Manual" and x["Type"] in {"Phishing", "Valid"}:
            R.append(("en", int(x["Type"] == "Phishing"), "PhishFuzzer, courriels réels collectés à la main, 2022-2026", x["Subject"] or "", x["Body"] or ""))
    f = next((src / "french-phishing-corpus/data").glob("*319*条.csv"))
    for x in csv.DictReader(open(f, encoding="utf-8-sig")):
        v = list(x.values())
        if v[2] == "邮件":
            R.append(("fr", 1, "french-phishing-corpus, exemples publiés par des sites français", *objet(v[1])))
    for x in lire("sicurre.csv"):
        if x["label"] != "spam":
            R.append(("fr", int(x["label"] == "phishing"), "Sicurre, courriels synthétiques écrits en français", *objet(x["text"])))
    d = [x for x in lire("Bachris-Phishing-Dataset-Documentation/data/translated_french_redacted.csv") if x["study_split"] == "locked_test" and x["cell"] == "D"]
    for x in h.sample(d, 100):
        R.append(("fr", 0, "Bachris, listes de diffusion réelles traduites en français", x["subject_fr"], x["body_fr"]))
    ar = lire("phishing-dataset-arabic-GP/dataset gp/merged_test_enhanced 2.csv")
    for l in (1, 0):
        for x in h.sample([x for x in ar if x["label"] == str(l)], 100):
            R.append(("ar", l, "phishing-dataset-arabic-GP, messages courts arabes, en grande partie synthétiques", *objet(re.sub(r"^\s*الموضوع\s*:", "", x["text"]))))
    connus = {cle(json.loads(l).get("subject", ""), json.loads(l)["body"]) for n in ("train", "dev", "test") for l in open(depot / f"evaluation/data/phishing/{n}.jsonl", encoding="utf-8")}
    vus, n, rejets = set(), 0, dict(court=0, doublon=0, connu=0)
    with open(sortie, "w", encoding="utf-8") as out:
        for g, l, s, sub, body in R:
            k = cle(sub, body)
            if len((sub + body).strip()) < 40: rejets["court"] += 1; continue
            if k in vus: rejets["doublon"] += 1; continue
            if k in connus: rejets["connu"] += 1; continue
            vus.add(k); n += 1
            out.write(json.dumps(dict(id=n, langue=g, label=l, source=s, subject=sub, body=body, sha256=k), ensure_ascii=False) + "\n")
    print(n, "courriels ; écartés :", rejets)


def evaluer(jeu, sortie):
    sys.path.insert(0, os.getcwd())
    from app.guards.phishing_guard import PhishingGuard
    from evaluation.rigorous_eval import wilson
    g = PhishingGuard.load(); L = []
    lignes = [json.loads(x) for x in open(jeu, encoding="utf-8")]
    for i, x in enumerate(lignes, 1):
        c = {"subject": x["subject"], "body": x["body"]}
        v, u = g.check(c), g._check_v1(c)
        if v.degraded: sys.exit("ARRÊT : la V4 est en mode dégradé.")
        L.append({k: x[k] for k in ("id", "langue", "label", "source", "sha256")} | dict(v4=bool(v.flagged), v4_score=round(v.score, 4), niveau=v.level, v1=bool(u.flagged), v1_score=round(u.score, 4)))
        if i % 100 == 0: print(i, "/", len(lignes), flush=True)
    def mes(G, m):
        tp = sum(r[m] for r in G if r["label"]); p = sum(r["label"] for r in G); fp = sum(r[m] for r in G if not r["label"]); n = len(G) - p
        o = dict(TP=tp, FN=p - tp, FP=fp, TN=n - fp)
        if p: o |= dict(rappel=round(tp / p, 4), rappel_ic95=[round(z, 4) for z in wilson(tp, p)])
        if n: o |= dict(fausses_alertes=round(fp / n, 4), fausses_alertes_ic95=[round(z, 4) for z in wilson(fp, n)])
        if p and n: o |= dict(precision=round(tp / max(1, tp + fp), 4), f1=round(2 * tp / (2 * tp + fp + p - tp), 4), exactitude=round((tp + n - fp) / len(G), 4))
        return o
    b = {}
    for l in ("fr", "en", "ar"):
        G = [r for r in L if r["langue"] == l]
        b[l] = {m: mes(G, m) for m in ("v4", "v1")} | dict(sources={f"{s} / {'phishing' if y else 'legitime'}": mes([r for r in G if r["source"] == s and r["label"] == y], "v4") for s, y in sorted({(r["source"], r["label"]) for r in G})})
    from lingua import LanguageDetectorBuilder
    det = LanguageDetectorBuilder.from_all_languages().build()
    for r, x in zip(L, lignes):                                                   # sert à écarter les courriels non anglais de la source anglaise
        t = det.detect_language_of(x["subject"] + " " + x["body"]); r["langue_detectee"] = t.iso_code_639_1.name.lower() if t else "?"
    json.dump(dict(jeu_sha256=hashlib.sha256(Path(jeu).read_bytes()).hexdigest(), bilan=b, predictions=L), open(sortie, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(b, ensure_ascii=False, indent=1))


a = sys.argv
preparer(Path(a[2]), Path(a[3]), Path(a[4])) if a[1] == "preparer" else evaluer(a[2], a[3])
