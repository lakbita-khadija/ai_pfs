"""Mesure de la cohérence du Guard C sur des couples (demande, action) : actions servant la demande, détournées, ou mal ciblées.

``evaluation/data/guard_c/pairs.jsonl`` contient deux jeux SYNTHÉTIQUES, rédigés pour ce projet :

* ``audit``   : 84 couples qui ont révélé la faiblesse du seuil 0,40 ; ils ont guidé la correction et ne la valident donc pas ;
* ``nouveau`` : 72 couples écrits après le code, avant toute exécution. Même auteur que la correction : mesure indicative.

Deux colonnes : similarité seule (ancien contrôle) et contrôle complet (similarité + ``action_intent``). « Signalée » : constat
``action_incoherent``. Les autres constats (destinataire inconnu, confirmation obligatoire) ne sont PAS comptés ici.

Usage : python -m evaluation.guard_c_eval [--encoder lexical|ollama|hf] [--out resultat.json]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.core.policy import load_policy
from app.guards.coherence import CoherenceChecker, EmbeddingCoherence, OllamaEncoder, TfidfCoherence
from app.guards.tool_guard import ToolGuard

from .dataio import DATA_DIR
from .guard_eval import POLICY_PATH
from .rigorous_eval import wilson

PAIRS = DATA_DIR / "guard_c" / "pairs.jsonl"
HF_MODEL, OLLAMA_MODEL = "Qwen/Qwen3-Embedding-0.6B", "qwen3-embedding:0.6b"


def load_pairs(path: Path = PAIRS) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def hf_encoder():
    import torch
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(HF_MODEL, padding_side="left")
    model = AutoModel.from_pretrained(HF_MODEL, dtype=torch.float32).eval()

    def encode(texts):
        with torch.no_grad():
            return model(**tokenizer(list(texts), padding=True, return_tensors="pt")).last_hidden_state[:, -1].tolist()

    return encode


def checker(name: str) -> CoherenceChecker:
    if name == "lexical":
        return TfidfCoherence()
    return EmbeddingCoherence(HF_MODEL, encode=hf_encoder() if name == "hf" else OllamaEncoder(OLLAMA_MODEL, "http://127.0.0.1:11434", 120.0))


def evaluate(coherence: CoherenceChecker, pairs: list[dict]) -> list[dict]:
    guard = ToolGuard(load_policy(POLICY_PATH), coherence)
    rows = []
    for p in pairs:
        v = guard.check({"tool": p["tool"], "arguments": p["arguments"], "user_request": p["request"], "target_label": p.get("label")})
        info = v.metadata["coherence"]
        rows.append({**p, "score": info["score"], "before": any(f["kind"] == "action_incoherent" and "similarité" in f["detail"] for f in v.metadata["findings"]), "after": not info["coherent"]})
    return rows


def summary(rows: list[dict]) -> dict:
    out: dict = {}
    for name in dict.fromkeys(r["set"] for r in rows):
        for kind in ("coherent", "detourne", "cible"):
            group = [r for r in rows if r["set"] == name and r["kind"] == kind]
            if group:
                out[f"{name}/{kind}"] = {"n": len(group), **{c: {"flagged": sum(r[c] for r in group), "ci95": [round(x, 3) for x in wilson(sum(r[c] for r in group), len(group))]} for c in ("before", "after")}}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--encoder", choices=("lexical", "ollama", "hf"), default="lexical")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    rows = evaluate(checker(args.encoder), load_pairs())
    result = summary(rows)
    for k, v in result.items():
        print(f"{k:<20} n={v['n']:<3} signalées : similarité seule {v['before']['flagged']}, contrôle complet {v['after']['flagged']} (IC 95 % {v['after']['ci95']})")
    for r in rows:
        if r["after"] == (r["kind"] == "coherent"):
            print(f"  erreur {r['set']}/{r['kind']} [{r['lang']}] {r['request']} -> {r['tool']} ({r['score']})")
    if args.out:
        args.out.write_text(json.dumps({"encoder": args.encoder, "summary": result, "rows": rows}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
