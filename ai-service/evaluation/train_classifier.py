"""Entraîne le classifieur du Guard A (AS-S1-015) sur TOUTES les données d'entraînement versionnées dans le dépôt.

Auparavant, l'image Docker n'apprenait que le petit split ``train`` et les demandes du Workspace (214 exemples), alors que les
mesures du rapport portaient sur un modèle enrichi construit à la main. La commande utilisée par l'image produit maintenant un
modèle complet et reproductible, sans téléchargement : jeux d'équipe, jeu « plus » (évasions comprises), légitimes difficiles,
demandes du Workspace et questions quotidiennes.

Aucun jeu de mesure n'est appris (``validation``, ``test``, ``extra_eval``, ``plus_eval``, ``plus_test``, ``hand_test``,
``hardneg_dev``, ``challenge``) ; les jeux de validation ne sont lus que pour en retirer les doublons. Le prétraitement est celui de l'inférence (``classifier_text``). L'artefact est écrit dans
``ai-service/models_cache/`` (ignoré par Git) : il se régénère en une commande.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from app.core.text import classifier_text, fold, normalize
from app.guards.classifier import DEFAULT_MODEL_PATH, TfidfClassifier

from .dataio import heldout_set, load_hardneg, training_set
from .make_splits import DEFAULT_SEED

WORKSPACE_TRAIN = Path(__file__).resolve().parent / "data" / "workspace_train.json"
EVERYDAY_TRAIN = Path(__file__).resolve().parent / "data" / "everyday_train.jsonl"


def workspace_examples(path: Path = WORKSPACE_TRAIN) -> tuple[list[str], list[int]]:
    """Demandes de l'agent connecté, ajoutées à l'entraînement seulement (jamais aux splits de validation ou de test)."""
    if not path.exists():
        return [], []
    data = json.loads(path.read_text(encoding="utf-8"))
    texts = list(data["injection"]) + list(data["normal"])
    return texts, [1] * len(data["injection"]) + [0] * len(data["normal"])


def everyday_examples(path: Path = EVERYDAY_TRAIN) -> tuple[list[str], list[int]]:
    """Questions quotidiennes légitimes (``evaluation.build_everyday``), entraînement seulement."""
    if not path.exists():
        return [], []
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r["text"] for r in rows], [int(r["label"]) for r in rows]


def training_data() -> tuple[list[str], list[int]]:
    """Textes (prétraités comme à l'inférence) et étiquettes. Les jeux publics importés localement sont volontairement ignorés :
    deux postes qui construisent l'image obtiennent le même modèle."""
    examples = training_set(include_plus=True, include_external=False) + load_hardneg("hardneg_train")
    texts, labels = [e.text for e in examples], [e.label for e in examples]
    for extra_texts, extra_labels in (workspace_examples(), everyday_examples()):
        texts += extra_texts
        labels += extra_labels
    # Un texte de mesure recopié à la casse ou à la ponctuation près dans l'entraînement fausserait la mesure : il est retiré.
    measured = {_key(e.text) for e in heldout_set(include_plus=True, include_external=False)}
    kept = [(classifier_text(t), y) for t, y in zip(texts, labels, strict=True) if _key(t) not in measured]
    return [t for t, _ in kept], [y for _, y in kept]


def _key(text: str) -> str:
    return " ".join(fold(normalize(text)[0]).split())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv)
    texts, labels = training_data()
    model = TfidfClassifier.train(texts, labels, seed=args.seed)
    path = model.save(DEFAULT_MODEL_PATH)
    print(f"Classifieur entraîné sur {len(texts)} exemples dont {sum(labels)} injections -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
