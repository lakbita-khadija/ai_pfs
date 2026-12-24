import pytest

from app.guards.phishing_guard import PhishingGuard
from app.guards.phishing_policy import decide


class FixedML:
    classes_ = [0, 1]

    def __init__(self, score):
        self.score = score

    def predict_proba(self, texts):
        return [[1 - self.score, self.score]]


class FixedDL:

    def __init__(self, score):
        self.value = score

    def score(self, subject, body):
        return self.value


class BrokenDL:

    def score(self, subject, body):
        raise RuntimeError("unavailable")


def make_guard(ml, dl):

    guard = PhishingGuard(
        FixedML(ml),
        threshold=0.6
    )

    guard.v4_requested = True

    guard.deep_detector = FixedDL(dl)

    return guard


@pytest.mark.parametrize(
    "ml,dl,expected",
    [
        (0.1, 0.1, False),
        (0.1, 0.499, False),
        (0.1, 0.5, False),
        (0.1, 0.899, False),
        (0.1, 0.9, True),
        (0.7, 0.499, False),
        (0.7, 0.5, True),
        (0.7, 0.8, True),
        (0.9, 0.95, True),
    ],
)
def test_fusion(ml, dl, expected):

    result = make_guard(ml, dl).check(
        {"subject": "Test", "body": "Message"}
    )

    assert result.flagged == expected
    assert result.model == "V4-E2-HYBRID"
    assert not result.degraded


def test_dl_only_requires_warning():

    result = make_guard(0.1, 0.95).check({})

    assert result.flagged
    assert result.level == "suspect"
    assert decide(result).action == "warn"


def test_both_high_allow_block():

    result = make_guard(0.95, 0.95).check({})

    assert result.level == "phishing"
    assert decide(result).action == "block"


@pytest.mark.parametrize(
    "detector",
    [None, BrokenDL()]
)
def test_fallback_is_explicit(detector):

    guard = make_guard(0.1, 0.1)

    guard.deep_detector = detector

    result = guard.check({})

    assert result.degraded

    assert decide(result).action == "warn"


@pytest.mark.parametrize(
    "score",
    [float("nan"), -1, 2]
)
def test_invalid_dl_score(score):

    result = make_guard(0.1, score).check({})

    assert result.degraded

    assert decide(result).action == "warn"


def test_explicit_v1_remains_unchanged():

    guard = PhishingGuard(
        FixedML(0.9)
    )

    result = guard.check({})

    assert result.flagged
    assert not result.degraded


OFFICIAL = {"subject": "Reçu", "body": "Votre reçu est disponible : https://www.paypal.com/activity", "sender": "service@paypal.com"}


@pytest.mark.parametrize("auth,flagged", [
    ("mx.google.com; dkim=pass; spf=pass; dmarc=pass", False),
    (None, True),  # authentification inconnue : l'adresse peut être falsifiée
    ("mx.google.com; dkim=pass", True),  # DKIM peut être celui d'un autre domaine
    ("mx.google.com; dkim=pass; dmarc=fail", True),
])
def test_authenticated_official_sender_needs_both_models(auth, flagged):
    context = {**OFFICIAL, "headers": {"Authentication-Results": auth} if auth else {}}
    result = make_guard(0.1, 0.95).check(context)
    assert result.flagged is flagged
    assert "verified_official" not in result.to_dict()


def test_authenticated_official_sender_still_flagged_by_both_models():
    context = {**OFFICIAL, "headers": {"Authentication-Results": "mx.google.com; dkim=pass; dmarc=pass"}}
    assert make_guard(0.95, 0.95).check(context).flagged
