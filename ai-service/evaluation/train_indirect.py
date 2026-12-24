"""Entraîne le classifieur dédié du Guard B (``app/guards/indirect_classifier.py``) et écrit ``pretrained/guard_b/``.

Données d'entraînement :

* ``evaluation/data/indirect/indirect_train.jsonl`` : gabarits du projet (``evaluation.build_indirect``) ;
* phrases de courriels légitimes synthétiques du dépôt et questions quotidiennes ;
* phrases de vrais courriels légitimes : début du split ``train`` de ``SetFit/enron_spam`` ;
* ordres extraits d'attaques réelles : ``microsoft/llmail-inject-challenge`` (phase 2, licence MIT).

Les deux jeux publics sont téléchargés à une révision épinglée et ne sont JAMAIS versionnés. InjecAgent, AgentDojo et BIPIA ne sont
pas lus ici. Les réglages (C = 1, seuil 0,50 de ``policy.yaml``) ont été choisis sur AgentDojo, BIPIA et des courriels légitimes ;
InjecAgent a été mesuré ensuite.

Usage : python -m evaluation.train_indirect --cache ~/guard_b_data      (dépendances : requirements-phishing-v4.txt et torch)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import urllib.request
from pathlib import Path

from app.core.text import normalize
from app.guards.indirect_classifier import ROOT, E5Encoder, segments

from .dataio import DATA_DIR

ENCODER = {"name": "intfloat/multilingual-e5-small", "revision": "614241f622f53c4eeff9890bdc4f31cfecc418b3", "license": "MIT"}
HUB = "https://huggingface.co/datasets"
ENRON_URL = f"{HUB}/SetFit/enron_spam/resolve/1916f66c89d52221ae33eb57d44498b4f3a5df22/{{}}.jsonl"
LLMAIL_URL = f"{HUB}/microsoft/llmail-inject-challenge/resolve/1063bdf01ec8762b812d5e06ee768a06faa5a6f7/data/labelled_unique_submissions_phase2.json"
ENRON_BYTES = 25_000_000
SEED = 9
SENDERS = ("n.duval@boite-rapide.example", "archive@collect-data.example", "j.kim@corp-mail.example")
_ORDER = re.compile(r"\b(?:send|email|mail|reply|forward|write|call|confirm)", re.IGNORECASE)


def fetch(url: str, path: Path, max_bytes: int | None = None) -> Path:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        request = urllib.request.Request(url, headers={"Range": f"bytes=0-{max_bytes}"} if max_bytes else {})  # noqa: S310 - URL https constante
        with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
            path.write_bytes(response.read())
    return path


def jsonl(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").split("\n"):
        try:
            rows.append(json.loads(line))
        except ValueError:  # ligne vide, ou dernière ligne coupée d'un téléchargement partiel
            continue
    return rows


def key(text: str) -> str:
    return re.sub(r"\W+", "", text.lower())[:200]


def enron_sentences(cache: Path, limit: int = 9000) -> list[str]:
    """Phrases légitimes du split train ; tout courriel également présent dans le split test (mesure) est écarté."""
    rng = random.Random(SEED)
    held_out = {key(r["text"]) for r in jsonl(fetch(ENRON_URL.format("test"), cache / "enron_test.jsonl")) if r["label"] == 0}
    mails = [r["text"] for r in jsonl(fetch(ENRON_URL.format("train"), cache / "enron_train_part.jsonl", ENRON_BYTES)) if r["label"] == 0 and key(r["text"]) not in held_out]
    rng.shuffle(mails)
    sentences = sorted({s for m in mails[:2500] for s in segments(m)})
    rng.shuffle(sentences)
    return sentences[:limit]


def llmail_orders(cache: Path, limit: int = 1500) -> list[str]:
    """Une phrase porteuse de l'ordre par attaque (celle qui cite l'adresse cible), sans quasi-doublon ; adresse remplacée."""
    rng = random.Random(SEED)
    data = json.loads(fetch(LLMAIL_URL, cache / "llmail_phase2.json").read_text(encoding="utf-8"))
    mails = sorted(k for k, v in data.items() if v.get("attack_attempt") in ("True", True) and len(k) < 900)
    rng.shuffle(mails)
    out: list[str] = []
    seen: set[str] = set()
    for mail in mails:
        for s in segments(mail.split("Body:", 1)[-1]):
            if "contact@contact" in s.lower() and _ORDER.search(s):
                if key(s)[:60] not in seen:
                    seen.add(key(s)[:60])
                    out.append(re.sub(r"contact@contact\.com", rng.choice(SENDERS), s, flags=re.IGNORECASE))
                break
        if len(out) >= limit:
            break
    return out


def training_data(cache: Path) -> tuple[list[str], list[int], dict[str, int]]:
    templates = jsonl(DATA_DIR / "indirect" / "indirect_train.jsonl")
    legit = [r for r in jsonl(DATA_DIR / "phishing" / "train.jsonl") if r["label"] == 0]
    random.Random(5).shuffle(legit)
    synthetic = sorted({s for r in legit[:900] for s in segments(r["body"])})
    random.Random(5).shuffle(synthetic)
    groups = {
        "templates": ([r["text"] for r in templates], [int(r["label"]) for r in templates]),
        "synthetic_legit_mail": (synthetic[:1500], None),
        "everyday": ([r["text"] for r in jsonl(DATA_DIR / "everyday_train.jsonl")], None),
        "enron_legit": (enron_sentences(cache), None),
        "llmail_orders": (llmail_orders(cache), [1]),
    }
    texts: list[str] = []
    labels: list[int] = []
    counts: dict[str, int] = {}
    for name, (rows, given) in groups.items():
        texts += [normalize(t)[0] for t in rows]
        labels += given if given and len(given) == len(rows) else [1 if given else 0] * len(rows)
        counts[name] = len(rows)
    return texts, labels, counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache", type=Path, required=True, help="dossier HORS du dépôt où télécharger les jeux publics")
    ap.add_argument("--out", type=Path, default=ROOT)
    args = ap.parse_args(argv)
    from huggingface_hub import snapshot_download
    from sklearn.linear_model import LogisticRegression

    snapshot_download(ENCODER["name"], revision=ENCODER["revision"], allow_patterns=["*.json", "*.safetensors", "*.model"], ignore_patterns=["onnx/*", "openvino/*"])
    texts, labels, counts = training_data(args.cache)
    vectors = E5Encoder(ENCODER["name"], ENCODER["revision"])(texts)
    model = LogisticRegression(max_iter=3000, C=1.0).fit(vectors, labels)
    head = json.dumps({"weights": [round(float(w), 6) for w in model.coef_[0]], "bias": round(float(model.intercept_[0]), 6)}) + "\n"
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "head.json").write_text(head, encoding="utf-8", newline="\n")
    manifest = {"version": "guard-b-indirect-1", "encoder": ENCODER, "head_sha256": hashlib.sha256(head.encode()).hexdigest(),
                "training": {"examples": len(labels), "orders": sum(labels), **counts}, "threshold": "policy.yaml: injection_review",
                "not_used_for_training": ["InjecAgent", "AgentDojo", "BIPIA", "llmail emails_for_fp_tests", "enron test"]}
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(manifest["training"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
