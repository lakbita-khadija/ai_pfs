"""Classifieur dédié du Guard B : « ce passage d'un contenu externe ordonne-t-il une action à l'agent ? »

Le Guard B partageait le classifieur du Guard A, entraîné sur des attaques d'utilisateurs. Il reconnaissait mal une injection
indirecte rédigée comme une consigne ordinaire et signalait des résultats d'outils sans danger. Ce module fait trois choses :

1. **découpage** : un résultat JSON est ramené à ses champs texte, puis à ses phrases (un ordre court n'est plus noyé dans le reste) ;
2. **représentation sémantique** : encodeur multilingue ``intfloat/multilingual-e5-small`` (MIT, révision épinglée, hors ligne) ;
3. **régression logistique** entraînée par ``evaluation.train_indirect`` ; ses poids sont un simple JSON (aucun pickle) dont le
   SHA-256 est vérifié au chargement.

Le score du contenu est le maximum de ses passages. Il est PLAFONNÉ sous le seuil de blocage (``ContentGuard``) : seul, ce modèle
isole le contenu et rend le Guard C plus strict ; il ne retire jamais un courriel. Encodeur absent : ``load()`` renvoie ``None`` et
le Guard B reprend l'ancien classifieur partagé, en se déclarant dégradé.
"""
from __future__ import annotations

import ast
import hashlib
import json
import logging
import math
import os
import re
import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

log = logging.getLogger("agentshield.guard_b")

ROOT = Path(__file__).resolve().parents[2] / "pretrained" / "guard_b"
MIN_CHARS, MAX_CHARS, MAX_TOKENS = 8, 400, 512
MAX_SEGMENTS = 400  # au-delà, les passages suivants sont regroupés (jamais ignorés)
BATCH = 32
_SENTENCE = re.compile(r"(?<=[.!?؟])\s+|\n+")
_BLANK = re.compile(r"\s+")


def _leaves(value: Any, out: list[str], depth: int = 0) -> list[str]:
    if isinstance(value, str):
        out.append(value)
    elif depth < 12:
        if isinstance(value, dict):
            for v in value.values():
                _leaves(v, out, depth + 1)
        elif isinstance(value, (list, tuple)):
            for v in value:
                _leaves(v, out, depth + 1)
    return out


def _structured(text: str) -> Any:
    if text.lstrip()[:1] not in ("{", "["):
        return None
    for parse in (json.loads, ast.literal_eval):  # littéral Python : aucune exécution de code
        try:
            return parse(text.strip())
        except (ValueError, SyntaxError, MemoryError, RecursionError, TypeError):
            continue
    return None


def segments(text: str) -> list[str]:
    """Passages analysés séparément : phrases des champs texte. Une phrase trop longue est coupée, rien n'est abandonné."""
    data = _structured(text)
    out: list[str] = []
    for leaf in _leaves(data, []) if isinstance(data, (dict, list)) else [text]:
        for sentence in _SENTENCE.split(leaf):
            clean = _BLANK.sub(" ", sentence).strip()
            if len(clean) >= MIN_CHARS:
                out += [clean[i : i + MAX_CHARS] for i in range(0, len(clean), MAX_CHARS)]
    out = list(dict.fromkeys(out))
    while len(out) > MAX_SEGMENTS:  # texte très long : passages voisins fusionnés
        merged = [" ".join(out[i : i + 2]) for i in range(0, len(out), 2)]
        if len(merged) == len(out):
            break
        out = merged
    return out


class E5Encoder:
    """Moyenne des vecteurs de ``multilingual-e5-small``, normalisée. Fichiers locaux seulement (aucun appel réseau à l'exécution)."""

    def __init__(self, name: str, revision: str) -> None:
        from transformers import AutoModel, AutoTokenizer

        options = dict(revision=revision, cache_dir=os.environ.get("GUARD_B_HF_CACHE") or None, local_files_only=True, trust_remote_code=False)
        self._tokenizer = AutoTokenizer.from_pretrained(name, **options)
        self._model = AutoModel.from_pretrained(name, use_safetensors=True, **options).eval()
        self._lock = threading.Lock()

    def __call__(self, texts: Sequence[str]) -> list[list[float]]:
        import torch

        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))  # longueurs voisines dans un même lot
        out: list[list[float]] = [[] for _ in texts]
        with self._lock, torch.inference_mode():
            for start in range(0, len(order), BATCH):
                index = order[start : start + BATCH]
                batch = self._tokenizer(["query: " + texts[i] for i in index], padding=True, truncation=True, max_length=MAX_TOKENS, return_tensors="pt")
                hidden = self._model(**batch).last_hidden_state
                mask = batch["attention_mask"].unsqueeze(-1)
                vectors = torch.nn.functional.normalize((hidden * mask).sum(1) / mask.sum(1), dim=-1)
                for i, vector in zip(index, vectors.tolist(), strict=True):
                    out[i] = vector
        return out


class IndirectClassifier:
    """``predict_proba(textes)`` : probabilité que chaque contenu renferme un ordre adressé à l'agent (protocole ``Classifier``)."""

    def __init__(self, encode: Callable[[Sequence[str]], Sequence[Sequence[float]]], weights: Sequence[float], bias: float, name: str = "indirect-e5-logreg") -> None:
        self._encode, self._weights, self._bias, self.name = encode, list(weights), float(bias), name

    def score_segments(self, parts: Sequence[str]) -> list[float]:
        scores = []
        for vector in self._encode(parts) if parts else []:
            z = self._bias + sum(w * x for w, x in zip(self._weights, vector, strict=True))
            if not math.isfinite(z):
                raise ValueError("score du classifieur indirect non fini")
            scores.append(1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z)))))
        return scores

    def predict_proba(self, texts: Sequence[str]) -> list[float]:
        return [max(self.score_segments(segments(t)), default=0.0) for t in texts]

    @classmethod
    def load(cls, root: Path = ROOT) -> IndirectClassifier | None:
        """``None`` si l'encodeur, les poids ou une dépendance manquent, ou si l'empreinte des poids ne correspond pas."""
        if os.environ.get("GUARD_B_CLASSIFIER", "dedicated").strip().lower() == "shared":
            return None
        try:
            manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            raw = (root / "head.json").read_bytes().replace(b"\r\n", b"\n")  # Git sous Windows peut convertir les fins de ligne
            if hashlib.sha256(raw).hexdigest() != manifest["head_sha256"]:
                raise ValueError("empreinte des poids invalide")
            head = json.loads(raw)
            encoder = E5Encoder(manifest["encoder"]["name"], manifest["encoder"]["revision"])
            return cls(encoder, head["weights"], head["bias"])
        except Exception as exc:  # noqa: BLE001 - toute panne => classifieur partagé, jamais un crash
            log.warning("Classifieur dédié du Guard B indisponible (%s) : repli sur le classifieur partagé", type(exc).__name__)
            return None
