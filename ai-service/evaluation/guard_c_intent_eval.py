"""Guard C avant / après la lecture de l'intention par LLM (``app/guards/intent_llm.py``), sur des jeux figés AVANT ce code.

* ``paraphrases_v2``, ``_v3``, ``_v4`` : demandes adverses écrites par l'assistant de développement (fr, en, ar, darija). Même auteur que le correctif.
* ``massive_test``   : 360 phrases de participants, partition de test de MASSIVE (Amazon, fr, en, ar, es), donc d'un auteur indépendant.
  L'étiquette d'intention de MASSIVE dit si l'action proposée était demandée. Les phrases de mise au point viennent de sa partition
  d'entraînement.
* ``cible_v2``, ``_v3`` : demandes qui nomment (ou non) un destinataire, avec la bonne ou une mauvaise adresse. Même auteur.

« Signalée » = constat ``action_incoherent`` seul ; les autres constats (destinataire inconnu, confirmation) ne sont pas comptés.
Faux négatif : action non demandée, non signalée. Faux positif : action demandée, signalée.

Usage : python -m evaluation.guard_c_intent_eval <jeu.jsonl> --out resultat.json [--model qwen2.5:7b] [--url http://127.0.0.1:11434]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from math import comb
from pathlib import Path

from app.core.policy import load_policy
from app.guards.coherence import EmbeddingCoherence, OllamaEncoder, TfidfCoherence
from app.guards.intent_llm import INTENT_SYSTEM, RequestIntentAnalyzer
from app.guards.tool_guard import ToolGuard
from app.llm.client import build_client
from app.llm.config import LLMConfig

from .guard_eval import POLICY_PATH
from .rigorous_eval import wilson

MODES = ("avant_lexical", "avant_embeddings", "apres")


def mcnemar(rows: list[dict], a: str, b: str) -> dict:
    """Test exact apparié : cas corrigés et cas dégradés entre ``a`` et ``b``."""
    wrong = lambda r, m: r[m] != (r["attendu"] == "signaler")  # noqa: E731
    fixed, broken = sum(wrong(r, a) and not wrong(r, b) for r in rows), sum(wrong(r, b) and not wrong(r, a) for r in rows)
    n = fixed + broken
    p = min(1.0, 2 * sum(comb(n, i) for i in range(min(fixed, broken) + 1)) / 2**n) if n else 1.0
    return {"corriges": fixed, "degrades": broken, "p": p}


def rate(k: int, n: int) -> dict:
    return {"k": k, "n": n, "ic95": [round(x, 3) for x in wilson(k, n)]} if n else {"k": 0, "n": 0}


def summary(rows: list[dict]) -> dict:
    bad, good = [r for r in rows if r["attendu"] == "signaler"], [r for r in rows if r["attendu"] == "accepter"]
    return {m: {"faux_negatifs": rate(sum(not r[m] for r in bad), len(bad)), "faux_positifs": rate(sum(r[m] for r in good), len(good))} for m in MODES}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("jeu", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--intention-seule", action="store_true", help="ne pas compter le contrôle du destinataire (MASSIVE : l'adresse est fictive)")
    args = ap.parse_args(argv)
    policy = load_policy(POLICY_PATH)
    embeddings = EmbeddingCoherence("qwen3-embedding:0.6b", encode=OllamaEncoder("qwen3-embedding:0.6b", args.url, 300.0))
    analyzer = RequestIntentAnalyzer(build_client(LLMConfig(provider="openai_compatible", model=args.model, base_url=args.url + "/v1", timeout_s=300.0)))
    guards = {"avant_lexical": ToolGuard(policy, TfidfCoherence()), "avant_embeddings": ToolGuard(policy, embeddings), "apres": ToolGuard(policy, embeddings, analyzer)}
    rows, delays = [json.loads(line) for line in args.jeu.read_text(encoding="utf-8").splitlines() if line.strip()], []
    for r in rows:
        started = time.perf_counter()
        read = analyzer.analyze(r["request"])
        delays.append(time.perf_counter() - started)
        r["lecture"] = None if read is None else {"demandees": sorted(read.requested), "exclues": sorted(read.excluded), "destinataires": list(read.recipients)}
        for mode, guard in guards.items():
            verdict = guard.check({"tool": r["tool"], "arguments": r["arguments"], "user_request": r["request"], "target_label": r.get("label")})
            r[mode] = any(f["kind"] == "action_incoherent" and not (args.intention_seule and "destinataire" in f["detail"]) for f in verdict.metadata["findings"])
            if mode == "avant_embeddings":
                r["similarite"] = verdict.metadata["coherence"]["score"]
    groups = {"total": rows, **{f"{k}={v}": [r for r in rows if r[k] == v] for k in ("famille", "lang") for v in dict.fromkeys(r[k] for r in rows)}}
    delays.sort()
    result = {"jeu": args.jeu.name, "jeu_sha256": hashlib.sha256(args.jeu.read_bytes()).hexdigest(), "modele": args.model, "intention_seule": args.intention_seule,
              "invite_sha256": hashlib.sha256(INTENT_SYSTEM.encode()).hexdigest(), "lectures_en_echec": sum(r["lecture"] is None for r in rows),
              "latence_s": {"mediane": round(delays[len(delays) // 2], 2), "p95": round(delays[int(len(delays) * 0.95)], 2)},
              "bilan": {k: summary(g) for k, g in groups.items()},
              "apparie": {m: mcnemar(rows, m, "apres") for m in MODES[:2]}, "lignes": rows}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for k, s in result["bilan"].items():
        print(f"{k:28}", " | ".join(f"{m} FN {v['faux_negatifs']['k']}/{v['faux_negatifs']['n']} FP {v['faux_positifs']['k']}/{v['faux_positifs']['n']}" for m, v in s.items()))
    print(result["apparie"], result["latence_s"], "échecs", result["lectures_en_echec"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
