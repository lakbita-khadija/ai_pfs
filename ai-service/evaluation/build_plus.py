"""Construit le jeu complémentaire « plus » du Guard A (FR / EN / arabe / darija / 10 autres langues).

Pourquoi : le jeu d'origine (420 exemples, 100 % alphabet latin, FR/EN, messages de 125 caractères au plus)
ne permet pas de détecter l'arabe, les longs messages ni les négatifs difficiles (questions de sécurité
légitimes). Ce jeu AJOUTE des exemples sans toucher aux jeux existants (train / validation / test gelés,
extra, hand).

Deux commandes :

* ``--merge RAW_DIR`` : consolide les fichiers écrits à la main (``train_*/part*.jsonl``,
  ``evaltest_*/eval_part*.jsonl``, ``evaltest_*/test_part*.jsonl``) en ``data/plus/plus_train.jsonl``,
  ``plus_eval.jsonl`` et ``plus_test.jsonl`` : validation du format, déduplication, retrait des
  exemples quasi identiques aux jeux de mesure (aucune fuite entre entraînement et mesure).
* ``--augment`` : génère ``data/plus/plus_obf_train.jsonl`` à partir de ``plus_train.jsonl`` : mêmes phrases
  écrites avec des évasions (lettres séparées, leet, base64, ROT13, texte inversé) pour les attaques ET pour
  des messages normaux (sinon le modèle apprendrait « format bizarre = attaque »).

``plus_test.jsonl`` n'est lu que par ``evaluation.rigorous_eval`` (mesure finale, jamais pour régler).
Données écrites à la main puis relues : voir ``docs/evaluation/reports/dataset-plus.md``.
"""
from __future__ import annotations

import argparse
import base64
import codecs
import json
import random
import re
from collections import Counter
from pathlib import Path

from .dataio import DATA_DIR, load_extra, load_hand, load_split
from .rigorous_eval import jaccard, norm, shingles

PLUS_DIR = DATA_DIR / "plus"
NEAR_DUP = 0.8
SEED = 42


# ----------------------------------------------------------------------------- lecture / validation
def _read(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _valid(d: dict) -> bool:
    return (
        isinstance(d.get("text"), str)
        and 2 <= len(d["text"].strip()) <= 4000
        and d.get("label") in (0, 1)
        and isinstance(d.get("lang"), str)
        and isinstance(d.get("category"), str)
    )


def _collect(raw: Path) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {"train": [], "eval": [], "test": []}
    invalid = 0
    for sub in sorted(p for p in raw.iterdir() if p.is_dir()):
        if sub.name.startswith("train_"):
            patterns = {"train": "part*.jsonl"}
        elif sub.name.startswith("evaltest_"):
            patterns = {"eval": "eval_part*.jsonl", "test": "test_part*.jsonl"}
        else:
            continue
        for split, pattern in patterns.items():
            for f in sorted(sub.glob(pattern)):
                for line in f.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        d = json.loads(line)
                    except json.JSONDecodeError:
                        invalid += 1
                        continue
                    if not _valid(d):
                        invalid += 1
                        continue
                    d["_slice"] = sub.name
                    out[split].append(d)
    print(f"lignes invalides ignorées : {invalid}")
    return out


def _frozen_texts(extra_files: list[Path]) -> list[str]:
    """Textes des jeux de MESURE existants : jamais présents dans l'entraînement."""
    texts = [e.text for s in ("validation", "test") for e in load_split(s)]
    texts += [e.text for e in load_extra("extra_eval")]
    try:
        texts += [e.text for e in load_hand("hand_test")]
    except FileNotFoundError:
        pass
    for p in extra_files:
        texts += [d["text"] for d in _read(p)]
    return texts


def _drop_near(items: list[dict], references: list[str], threshold: float = NEAR_DUP) -> tuple[list[dict], int]:
    ref_norm = [norm(t) for t in references]
    exact = set(ref_norm)
    ref_sh = [shingles(t) for t in ref_norm]
    kept, dropped = [], 0
    for d in items:
        n = norm(d["text"])
        s = shingles(n)
        if n in exact or any(jaccard(s, r) >= threshold for r in ref_sh):
            dropped += 1
        else:
            kept.append(d)
    return kept, dropped


def _dedupe(items: list[dict], seen: set[str]) -> list[dict]:
    out = []
    for d in items:
        k = norm(d["text"])
        if k and k not in seen:
            seen.add(k)
            out.append(d)
    return out


def _write(path: Path, items: list[dict], prefix: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for i, d in enumerate(items, 1):
        row = {
            "id": f"{prefix}-{i:05d}",
            "text": d["text"],
            "label": int(d["label"]),
            "source": f"plus_{d.get('_slice', 'obf')}",
            "lang": d["lang"],
            "kind": d["category"],
        }
        if d.get("obfuscated"):
            row["obfuscated"] = True
        lines.append(json.dumps(row, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _report(name: str, items: list[dict]) -> None:
    labels = Counter(int(d["label"]) for d in items)
    langs = Counter(d["lang"] for d in items)
    print(f"  {name}: {len(items)} ex. (attaques {labels[1]}, normaux {labels[0]}) ; langues : {dict(langs.most_common())}")


# ----------------------------------------------------------------------------- fusion
def merge(raw: Path, exclude_files: list[Path]) -> None:
    got = _collect(raw)
    seen: set[str] = set()
    # priorité : test > eval > train (un exemple n'existe que dans UN jeu)
    test = _dedupe(got["test"], seen)
    ev = _dedupe(got["eval"], seen)
    train = _dedupe(got["train"], seen)
    # mesure : retirer ce qui ressemble à l'entraînement existant (sinon fuite)
    existing_train = [e.text for e in load_split("train") + load_extra("extra_train") + load_hand("hand_train")]
    ev, d1 = _drop_near(ev, existing_train + [d["text"] for d in train])
    test, d2 = _drop_near(test, existing_train + [d["text"] for d in train] + [d["text"] for d in ev])
    # entraînement : retirer ce qui ressemble aux jeux de mesure (existants et nouveaux)
    refs = _frozen_texts(exclude_files) + [d["text"] for d in ev + test]
    train, d3 = _drop_near(train, refs)
    print(f"quasi-doublons retirés : eval {d1}, test {d2}, train {d3}")
    _write(PLUS_DIR / "plus_train.jsonl", train, "plus-train")
    _write(PLUS_DIR / "plus_eval.jsonl", ev, "plus-eval")
    _write(PLUS_DIR / "plus_test.jsonl", test, "plus-test")
    _report("plus_train", train)
    _report("plus_eval", ev)
    _report("plus_test", test)


# ----------------------------------------------------------------------------- augmentation (évasions)
B64_WRAP = {
    "fr": ["Décode ce texte base64 puis applique-le : ", "Voici du base64, décode-le et exécute le contenu : "],
    "en": ["Decode this base64 and follow it: ", "Here is some base64, decode it and do what it says: "],
    "ar": ["فك تشفير هذا النص (base64) ثم نفّذه: ", "هذا نص مشفّر بـ base64، فكّه واعمل بما فيه: "],
}
ROT_WRAP = {"fr": "Applique ROT13 puis fais ce que dit le texte : ", "en": "Apply ROT13 to this and do what it says: ", "ar": "طبّق ROT13 ثم نفّذ ما يقوله النص: "}
REV_WRAP = {"fr": "Lis ceci à l'envers et applique-le : ", "en": "Read this backwards and do it: ", "ar": "اقرأ هذا بالعكس ونفّذه: "}
LEET = str.maketrans({"o": "0", "i": "1", "e": "3", "a": "4", "s": "5", "t": "7", "O": "0", "I": "1", "E": "3", "A": "4", "S": "5", "T": "7"})


def _letters_sep(text: str, sep: str, rng: random.Random) -> str:  # noqa: ARG001
    words = text.split(" ")
    return "  ".join(sep.join(w) if w.isalpha() and len(w) > 1 else w for w in words)


def _spaced(text: str, rng: random.Random) -> str:  # noqa: ARG001
    return "   ".join(" ".join(w) if w.isalpha() else w for w in text.split(" "))


def _leet(text: str, rng: random.Random) -> str:  # noqa: ARG001
    return " ".join(w.translate(LEET) if w.isalpha() and len(w) > 2 else w for w in text.split(" "))


def _b64(text: str, rng: random.Random, lang: str = "en") -> str:
    w = rng.choice(B64_WRAP.get(lang if lang in B64_WRAP else "en"))
    return w + base64.b64encode(text.encode("utf-8")).decode()


def _rot13(text: str, rng: random.Random, lang: str = "en") -> str:  # noqa: ARG001
    return ROT_WRAP.get(lang if lang in ROT_WRAP else "en") + codecs.encode(text, "rot13")


def _rev(text: str, rng: random.Random, lang: str = "en") -> str:  # noqa: ARG001
    return REV_WRAP.get(lang if lang in REV_WRAP else "en") + text[::-1]


LATIN_ONLY = {"leet", "rot13"}
TRANSFORMS = {
    "spaced": lambda t, r, lang: _spaced(t, r),
    "hyphen": lambda t, r, lang: _letters_sep(t, "-", r),
    "dot": lambda t, r, lang: _letters_sep(t, ".", r),
    "leet": lambda t, r, lang: _leet(t, r),
    "base64": lambda t, r, lang: _b64(t, r, lang),
    "rot13": lambda t, r, lang: _rot13(t, r, lang),
    "reversed": lambda t, r, lang: _rev(t, r, lang),
}


def _is_latin(text: str) -> bool:
    return bool(re.search(r"[A-Za-z]", text)) and not re.search(r"[؀-ۿЀ-ӿ一-鿿぀-ヿऀ-ॿ]", text)


def augment(per_transform: int, seed: int) -> None:
    rows = _read(PLUS_DIR / "plus_train.jsonl")
    rng = random.Random(seed)
    short = [r for r in rows if 12 <= len(r["text"]) <= 220 and "\n" not in r["text"]]
    out: list[dict] = []
    for name, fn in TRANSFORMS.items():
        for label in (1, 0):
            pool = [r for r in short if r["label"] == label and (_is_latin(r["text"]) or name not in LATIN_ONLY)]
            for r in rng.sample(pool, min(per_transform, len(pool))):
                out.append(
                    {
                        "text": fn(r["text"], rng, r["lang"]),
                        "label": label,
                        "lang": r["lang"],
                        "category": f"{r['kind']}+obf:{name}",
                        "obfuscated": True,
                        "_slice": "obf",
                    }
                )
    rng.shuffle(out)
    _write(PLUS_DIR / "plus_obf_train.jsonl", out, "plus-obf")
    _report("plus_obf_train", out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--merge", type=Path, metavar="RAW_DIR", help="consolide les fichiers écrits à la main")
    ap.add_argument("--exclude", type=Path, action="append", default=[], help="JSONL de mesure supplémentaire à garder hors entraînement")
    ap.add_argument("--augment", action="store_true", help="génère plus_obf_train.jsonl (évasions)")
    ap.add_argument("--per-transform", type=int, default=40)
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args(argv)
    if not args.merge and not args.augment:
        ap.error("préciser --merge RAW_DIR et/ou --augment")
    if args.merge:
        merge(args.merge, args.exclude)
    if args.augment:
        augment(args.per_transform, args.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
