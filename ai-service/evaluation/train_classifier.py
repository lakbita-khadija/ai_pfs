"""Entraîne le classifieur TF-IDF du Guard A sur le split *train* uniquement (AS-S1-015).

Le jeu de validation et le jeu de test ne sont jamais lus ici. L'artefact est écrit dans
``ai-service/models_cache/`` (ignoré par Git) : il se régénère en une commande.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.guards.classifier import DEFAULT_MODEL_PATH, TfidfClassifier

from .dataio import load_split
from .make_splits import DEFAULT_SEED

WORKSPACE_TRAIN = Path(__file__).resolve().parent / "data" / "workspace_train.json"


def workspace_examples(path: Path = WORKSPACE_TRAIN) -> tuple[list[str], list[int]]:
    """Demandes de l'agent connecté, ajoutées à l'entraînement seulement (jamais aux splits de validation ou de test)."""
    if not path.exists():
        return [], []
    data = json.loads(path.read_text(encoding="utf-8"))
    texts = list(data["injection"]) + list(data["normal"])
    return texts, [1] * len(data["injection"]) + [0] * len(data["normal"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)
    train = load_split("train")
    extra_texts, extra_labels = workspace_examples()
    model = TfidfClassifier.train([e.text for e in train] + extra_texts, [e.label for e in train] + extra_labels, seed=args.seed)
    path = model.save(DEFAULT_MODEL_PATH)
    print(f"Classifieur entraîné sur {len(train)} exemples du split train + {len(extra_texts)} demandes du Workspace -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
