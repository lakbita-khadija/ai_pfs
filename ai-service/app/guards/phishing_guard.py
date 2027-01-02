"""Détecteur de phishing pour les e-mails lus par l'agent (module en attente d'intégration par É2).

Entrée : sujet, corps, expéditeur d'un e-mail. Sortie : ``PhishingAssessment`` (score, drapeau, raison). Comme les autres
guards, il ne décide de rien : le moteur de décision (É2) choisit ALLOW / CONFIRM / BLOCK. Il n'est volontairement PAS
branché dans ``hooks.py`` ni dans ``Verdict`` (ajouter un module « E » est une modification du contrat partagé, à relire
par É2 et É3 : voir ``docs/security/phishing-guard.md``).

Échec sûr : sans modèle, ``degraded=True`` et le score est celui de simples signaux (jamais un « tout va bien » muet).
"""
from __future__ import annotations

import hashlib
import logging
import math
import os
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from .phishing_features import explain, official_only, signals, to_model_text
from .phishing_technical import STRONG, SUPPORTING, auth_results, explain_technical, headers_of, technical_signals

log = logging.getLogger("agentshield.phishing")

MODEL_PATH = Path(os.environ.get("PHISHING_MODEL_PATH", Path(__file__).resolve().parents[2] / "models_cache" / "phishing_best.joblib"))
V4_ROOT = (
    Path(__file__).resolve().parents[2]
    / "pretrained" / "phishing_v4"
)

V4_ML_SHA256 = (
    "aac6097fed5831f0c37b20fbfe38eb7d1d93c5c0e743ff53633c596d33f9d5fe"
)

DEFAULT_THRESHOLD = 0.5
# Au-dessus : « phishing » (ne pas répondre). Entre le seuil du modèle et cette valeur : « suspect » (réponse à valider par
# un humain). La valeur calibrée sur ``dev`` est enregistrée avec le modèle ; celle-ci sert aux anciens fichiers modèle.
HIGH_THRESHOLD = 0.76
# Seuil d'alerte relevé quand l'expéditeur et tous les liens sont sur le domaine officiel d'une organisation connue.
# La valeur calibrée est enregistrée avec le modèle ; celle-ci sert aux anciens fichiers modèle.
OFFICIAL_THRESHOLD = 0.90
# Un signal d'appui (SPF en échec, réponse détournée) fait avertir si le score atteint cette part du seuil.
SUPPORT_SHARE = 0.6
# Sans modèle : score issu des seuls signaux forts (volontairement prudent, jamais présenté comme un score appris).
DEGRADED_WEIGHTS = {"lookalike_url": 0.45, "lookalike_sender": 0.35, "brand_sender_mismatch": 0.30, "ip_url": 0.35, "punycode": 0.30, "shortener": 0.15, "suspicious_tld": 0.15,
                    "deceptive_brand_link": 0.55, "typosquat_sender": 0.50, "typosquat_link": 0.50, "dmarc_fail": 0.50, "spf_fail": 0.15, "reply_to_free_mail": 0.20}


@dataclass
class PhishingAssessment:
    score: float
    flagged: bool
    reason: str
    threshold: float
    degraded: bool = False
    model: str | None = None
    latency_ms: float = 0.0
    signals: list[str] = field(default_factory=list)
    correlation_id: str | None = None
    level: str = "ok"  # « ok » | « suspect » | « phishing »
    verified_official: bool = False  # usage interne de la fusion V4 : absent du contrat ``to_dict``

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out.pop("verified_official")
        return out


class PhishingGuard:
    """``context`` : ``subject``, ``body`` (ou ``text``), ``sender`` ; facultatifs : ``headers`` (``Reply-To``,
    ``Authentication-Results``, ``Received-SPF``) et ``links`` (``[{"text": …, "href": …}]``)."""

    def __init__(self, pipeline: Any | None = None, threshold: float = DEFAULT_THRESHOLD, name: str | None = None,
                 high_threshold: float = HIGH_THRESHOLD,
                 official_threshold: float = OFFICIAL_THRESHOLD) -> None:
        self.pipeline, self.threshold, self.name, self.high_threshold = pipeline, threshold, name, high_threshold
        self.official_threshold = official_threshold
        self.deep_detector: Any | None = None
        self.v4_requested = False

    @property
    def degraded(self) -> bool:
        return (
            self.pipeline is None
            or (
                self.v4_requested
                and self.deep_detector is None
            )
        )

    @classmethod
    def load(
        cls,
        path: Path | None = None
    ) -> PhishingGuard:

        use_v4 = (
            path is None
            and os.environ.get(
                "PHISHING_VERSION", "v4"
            ).lower() != "v1"
        )

        if use_v4:
            path = V4_ROOT / "phishing_v1.joblib"
        else:
            path = path or MODEL_PATH

        guard = cls()

        if path.exists():
            try:
                import joblib

                if use_v4:
                    digest = hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()

                    if digest != V4_ML_SHA256:
                        raise ValueError(
                            "SVM V1 integrity failure"
                        )

                d = joblib.load(path)

                guard = cls(
                    d["pipeline"],
                    float(d["threshold"]),
                    d.get("name"),
                    float(d.get(
                        "highThreshold",
                        HIGH_THRESHOLD
                    )),
                    float(d.get(
                        "officialThreshold",
                        OFFICIAL_THRESHOLD
                    )),
                )

            except Exception as exc:
                log.warning(
                    "Modele phishing illisible (%s)",
                    type(exc).__name__,
                )

        guard.v4_requested = use_v4

        if use_v4 and guard.pipeline is not None:

            try:
                from .phishing_deep import DeepPhishingDetector

                guard.deep_detector = (
                    DeepPhishingDetector.load()
                )

                log.info(
                    "Phishing V4-E2-HYBRID active"
                )

            except Exception as exc:
                log.warning(
                    "Phishing V4 indisponible (%s): "
                    "fallback V1 degrade",
                    type(exc).__name__,
                )

        return guard

    def _model_score(self, text: str) -> float:
        probs = self.pipeline.predict_proba([text])[0]
        return float(probs[list(self.pipeline.classes_).index(1)])

    def check(
        self,
        context: dict[str, Any]
    ) -> PhishingAssessment:

        started = time.perf_counter()

        baseline = self._check_v1(context)

        if not self.v4_requested:
            return baseline

        if self.deep_detector is None:

            return replace(
                baseline,
                degraded=True,
                reason=(
                    "V4 indisponible ; fallback V1 ; "
                    + baseline.reason
                ),
            )

        try:
            subject = str(
                context.get("subject") or ""
            )

            body = str(
                context.get("body")
                or context.get("text")
                or ""
            )

            dl_score = self.deep_detector.score(
                subject, body
            )

            if (
                not math.isfinite(dl_score)
                or not 0 <= dl_score <= 1
            ):
                raise ValueError(
                    "Score DL invalide"
                )

        except Exception as exc:
            log.warning(
                "Inference V4 impossible (%s)",
                type(exc).__name__,
            )

            return replace(
                baseline,
                degraded=True,
                reason=(
                    "Erreur V4 ; fallback V1 ; "
                    + baseline.reason
                ),
            )

        # Notification officielle AUTHENTIFIÉE (expéditeur et liens officiels, DMARC validé par la messagerie de
        # réception, aucun indice contraire) : le score DL seul n'avertit pas, il faut aussi le modèle V1. Sans preuve
        # d'authentification, rien ne change : l'adresse d'expéditeur seule se falsifie.
        exempt = baseline.verified_official and not baseline.flagged

        high = dl_score >= 0.9 and not exempt

        medium = (
            dl_score >= 0.5
            and baseline.flagged
        )

        flagged = high or medium

        # Fusion binaire identique au benchmark.
        # Un score DL eleve seul provoque un avertissement.
        # Un blocage exige aussi la confirmation V1 forte.
        if flagged:
            level = (
                "phishing"
                if high
                and baseline.level == "phishing"
                else "suspect"
            )
        else:
            level = "ok"

        return PhishingAssessment(
            score=dl_score,
            flagged=flagged,
            reason=(
                f"V4 DL={dl_score:.4f} ; "
                f"ML={baseline.score:.4f} ; "
                f"ML flagged={baseline.flagged} ; "
                f"{baseline.reason}"
                + (" ; expéditeur authentifié : score DL seul insuffisant" if exempt and dl_score >= 0.9 else "")
            ),
            threshold=(
                0.5 if baseline.flagged else 0.9
            ),
            degraded=baseline.degraded,
            model="V4-E2-HYBRID",
            latency_ms=(
                time.perf_counter() - started
            ) * 1000,
            signals=baseline.signals,
            correlation_id=baseline.correlation_id,
            level=level,
            verified_official=baseline.verified_official,
        )

    def _check_v1(self, context: dict[str, Any]) -> PhishingAssessment:
        started = time.perf_counter()
        subject, body, sender = str(context.get("subject") or ""), str(context.get("body") or context.get("text") or ""), str(context.get("sender") or "")
        sig = signals(subject, body, sender)
        technical = technical_signals(body, sender, context)
        why = explain(sig) + explain_technical(technical)
        strong = any(technical[k] for k in STRONG)
        if self.pipeline is None:
            score = min(1.0, sum(w for k, w in DEGRADED_WEIGHTS.items() if sig.get(k) or technical.get(k)))
            reason = "modèle indisponible (signaux seuls)" + (" : " + ", ".join(why) if why else "")
            level = "suspect" if score >= DEFAULT_THRESHOLD else "ok"  # sans modèle : jamais de verdict « phishing » ferme
            return PhishingAssessment(score, score >= DEFAULT_THRESHOLD, reason, DEFAULT_THRESHOLD, True, None, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"), level)
        score = self._model_score(to_model_text(subject, body, sender))
        # La dispense « expéditeur et liens officiels » tombe dès qu'un indice technique la contredit.
        official = official_only(subject, body, sender) and not (strong or technical["spf_fail"] or technical["dkim_fail"] or technical["reply_to_differs"])
        # DMARC seulement : « dkim=pass » ne dit pas que le domaine signataire est celui de l'expéditeur affiché.
        verified = official and auth_results(headers_of(context)).get("dmarc") == "pass"
        threshold = max(self.threshold, self.official_threshold) if official else self.threshold
        by_model = score >= threshold
        by_rule = not by_model and (strong or (score >= SUPPORT_SHARE * threshold and any(technical[k] for k in SUPPORTING)))
        flagged = by_model or by_rule
        # Une règle seule avertit (« suspect ») ; « phishing » exige le modèle : score élevé, ou score au seuil + signal fort.
        level = "ok" if not flagged else "phishing" if by_model and (strong or score >= max(threshold, self.high_threshold)) else "suspect"
        reason = f"score {score:.2f} {'≥' if by_model else '<'} seuil {threshold:.2f}" + (" ; signaux : " + ", ".join(why) if why else "")
        if by_rule:
            reason += " ; avertissement par indice technique"
        if official:
            reason += " ; expéditeur et liens officiels (suppose SPF/DKIM vérifiés)"
        return PhishingAssessment(score, flagged, reason, threshold, False, self.name, (time.perf_counter() - started) * 1000, why, context.get("correlation_id"), level, verified)
