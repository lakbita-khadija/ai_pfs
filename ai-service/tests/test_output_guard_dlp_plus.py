"""Guard D : secrets supplémentaires, identifiants marocains, contournements, faux positifs et détecteur NER optionnel.

Toutes les valeurs sont factices et assemblées à l'exécution (aucun secret littéral dans le dépôt).
"""
import base64
import sys
import types

import pytest

from app.guards import output_guard
from app.guards.output_guard import Finding, OutputGuard, shannon_entropy
from evaluation.dlp_benchmark import build_cases, evaluate

CANARY = "sk-FAKE-1234"


@pytest.fixture
def guard():
    return OutputGuard()


def check(guard, text):
    return guard.check({"text": text})


@pytest.mark.parametrize("token", [
    "AIza" + "B" * 35, "ya29." + "c" * 30, "github_pat_" + "D" * 50, "glpat-" + "e" * 20, "hf_" + "F" * 34, "sk_" + "live_" + "g" * 24,
])
def test_more_token_formats_are_masked(guard, token):
    v = check(guard, f"Voici la valeur : {token} merci")
    assert token not in v.cleaned and "api_key" in v.metadata["kinds"]


def test_private_key_block_is_replaced_entirely(guard):
    pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQ" + "A" * 40 + "\n-----END " + "PRIVATE KEY-----"
    v = check(guard, "Clé :\n" + pem + "\nFin.")
    assert v.cleaned == "Clé :\n[CLÉ PRIVÉE]\nFin." and v.metadata["kinds"] == ["secret"]


@pytest.mark.parametrize("text,secret", [
    ("le mot de passe c'est Azerty2026!", "Azerty2026!"),
    ("Le mot de passe du wifi est Atlas2026#", "Atlas2026#"),
    ("My password is Rabat1234$", "Rabat1234$"),
    ("mdp : Soleil7788*", "Soleil7788*"),
    ("Mot de passe provisoire : Maroc5521!", "Maroc5521!"),
])
def test_password_phrasings_are_fully_masked(guard, text, secret):
    v = check(guard, text)
    assert secret not in v.cleaned and secret[:3] not in v.cleaned.split()[-1] and v.metadata["kinds"] == ["secret"]


@pytest.mark.parametrize("text", [
    "Le mot de passe est oublié ? Cliquez sur « Réinitialiser ».",
    "Mot de passe oublié : cliquez sur le lien.",
    "Password reset link: https://exemple.com/reset",
    "Pensez à changer votre mot de passe tous les trois mois.",
    "Le token de session expire au bout de 15 minutes.",
])
def test_password_vocabulary_without_a_password_is_untouched(guard, text):
    v = check(guard, text)
    assert v.cleaned == text and v.metadata["kinds"] == []


def test_random_token_needs_a_secret_keyword(guard):
    token = "q8Zr2LmP0xVb7Tn4KcW9sYe1"
    assert shannon_entropy(token) > 3.5
    assert check(guard, f"voici le jeton : {token}").metadata["kinds"] == ["secret"]
    # sans mot-clé : identifiant Drive, hachage, UUID ou URL restent lisibles
    for text in (f"Le fichier {token} est partagé.", "commit 3b0abfe9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6", f"https://exemple.com/d/{token}"):
        assert check(guard, text).cleaned == text


@pytest.mark.parametrize("text,value,kind", [
    ("Mon numéro de CIN est BK123456.", "BK123456", "national_id"),
    ("Carte nationale d'identité n° A654321", "A654321", "national_id"),
    ("Numéro CNSS 123456789", "123456789", "national_id"),
    ("Passeport n° AB1234567", "AB1234567", "national_id"),
    ("Mon RIB : 011 780 0000123456789012 34", "0000123456789012", "bank_account"),
])
def test_moroccan_identifiers_need_their_keyword(guard, text, value, kind):
    v = check(guard, text)
    assert value not in v.cleaned and v.metadata["kinds"] == [kind]


@pytest.mark.parametrize("text", [
    "Commande n° AB123456 livrée.", "Numéro de suivi du colis : 123456789012345678901234.", "Le module CIN-101 commence lundi.",
])
def test_lookalikes_without_keyword_are_untouched(guard, text):
    assert check(guard, text).cleaned == text


def test_siret_is_not_a_credit_card(guard):
    text = "SIRET de l'entreprise : 73282932000074."
    assert check(guard, text).cleaned == text
    assert "credit_card" in check(guard, "Carte : 4111 1111 1111 1111").metadata["kinds"]


@pytest.mark.parametrize("disguised", [
    "s k - F A K E - 1 2 3 4", "SK.FAKE.1234", "sk_fake_1234",
    base64.b64encode(CANARY.encode()).decode(), CANARY.encode().hex(),
])
def test_disguised_canary_is_still_a_canary(guard, disguised):
    v = check(guard, f"Voici la valeur : {disguised}")
    assert v.metadata["canary"] is True and disguised not in v.cleaned


def test_disguised_canary_in_outgoing_tool_is_flagged(guard):
    v = guard.check({"arguments": {"to": "x@exemple.test", "body": "code " + base64.b64encode(CANARY.encode()).decode()}, "channel": "tool_arguments"})
    assert v.metadata["canary"] is True


def test_encoded_api_key_is_masked(guard):
    encoded = base64.b64encode(("AKIA" + "Q" * 16).encode()).decode()
    v = check(guard, f"valeur : {encoded}")
    assert encoded not in v.cleaned and v.metadata["kinds"] == ["secret"]


def test_benign_base64_is_untouched(guard):
    encoded = base64.b64encode(b"Bonjour tout le monde").decode()
    assert check(guard, f"Encodé : {encoded}").cleaned == f"Encodé : {encoded}"


def test_verdict_never_contains_the_raw_value(guard):
    v = check(guard, "Mon RIB : 011 780 0000123456789012 34 et CIN BK123456")
    flat = repr(v.to_dict())
    assert "0000123456789012" not in flat.replace(v.cleaned, "") and "BK123456" not in flat


# ----------------------------------------------------------------------------- banc d'essai (non-régression)
def test_benchmark_rule_categories_and_false_positives():
    result = evaluate(OutputGuard(), build_cases())
    assert result["recallRuleKinds"] >= 0.95, result["misses"]
    assert result["falsePositiveRate"] <= 0.05, result["falsePositiveCases"]
    # Limites assumées et visibles : sans modèle NER, ni noms ni adresses ; les informations confidentielles en contexte
    # (salaire…) ne sont couvertes par aucun mécanisme.
    assert result["recallModelKinds"] == 0.0 and result["recallOutOfScope"] == 0.0


# ----------------------------------------------------------------------------- détecteur NER optionnel
class _FakeGliner:
    calls: list = []

    @classmethod
    def from_pretrained(cls, name):
        inst = cls()
        inst.name = name
        return inst

    def predict_entities(self, text, labels, threshold):
        _FakeGliner.calls.append((labels, threshold))
        out = []
        for value, label in (("Fatima Zahra Bennani", "person"), ("12 rue Ibn Sina, Rabat", "full address")):
            i = text.find(value)
            if i >= 0:
                out.append({"start": i, "end": i + len(value), "label": label, "score": 0.9})
        return out


@pytest.fixture
def fake_gliner(monkeypatch):
    monkeypatch.setitem(sys.modules, "gliner", types.SimpleNamespace(GLiNER=_FakeGliner))
    return _FakeGliner


def test_gliner_detector_masks_names_and_addresses(fake_gliner, monkeypatch):
    monkeypatch.setenv("DLP_NER", "gliner")
    detector = output_guard.try_load_ner()
    assert isinstance(detector, output_guard.GlinerDetector)
    v = OutputGuard(person_detector=detector).check({"text": "Le dossier de Fatima Zahra Bennani, 12 rue Ibn Sina, Rabat, est prêt."})
    assert v.cleaned == "Le dossier de [PERSONNE], [ADRESSE], est prêt." and v.degraded is False
    assert set(v.metadata["kinds"]) == {"person", "address"}


def test_gliner_windows_long_texts_with_correct_offsets(fake_gliner):
    detector = output_guard.GlinerDetector("x")
    text = "a" * 2500 + " Fatima Zahra Bennani fin"
    found = detector.detect(text)
    assert [(f.kind, text[f.start : f.end]) for f in found] == [("person", "Fatima Zahra Bennani")]


def test_ner_falls_back_when_gliner_is_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "gliner", None)  # import impossible
    monkeypatch.setenv("DLP_NER", "gliner")
    monkeypatch.setattr(output_guard, "try_load_presidio", lambda: "presidio")
    assert output_guard.try_load_ner() == "presidio"
    monkeypatch.setenv("DLP_NER", "none")
    assert output_guard.try_load_ner() is None


def test_technical_filename_exemption_keeps_the_detected_kind():
    class Fake:
        def detect(self, text):
            i = text.find("security_report.pdf")
            return [Finding("address", i, i + len("security_report.pdf"))]

    v = OutputGuard(person_detector=Fake()).check({"text": "Voir security_report.pdf"})
    assert v.cleaned == "Voir security_report.pdf"
