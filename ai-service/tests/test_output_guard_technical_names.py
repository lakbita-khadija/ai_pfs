"""Guard D : faux positifs « personne » sur les noms techniques, sans affaiblir la DLP.

Le détecteur de personnes est SIMULÉ (il prend « security_report » pour un nom propre, comme le NER constaté en production) :
ces tests prouvent la logique d'exemption, pas le comportement de Presidio/spaCy.
"""
import re

import pytest

from app.guards.output_guard import Finding, OutputGuard


class NoisyNER:
    NAMES = r"security_report|Jean Dupont|Jean_Dupont|Rapport_Final|jean_dupont|Marie Curie"

    def detect(self, text):
        return [Finding("person", m.start(), m.end()) for m in re.finditer(self.NAMES, text)]


@pytest.fixture
def guard():
    return OutputGuard(person_detector=NoisyNER())


def final(guard, text, **kw):
    return guard.check({"text": text, "channel": "final_response", **kw})


def test_technical_file_name_is_not_masked(guard):
    v = final(guard, "J'ai trouvé security_report.pdf dans le dossier.")
    assert v.cleaned == "J'ai trouvé security_report.pdf dans le dossier." and v.score == 0.0 and v.metadata["kinds"] == []
    assert v.metadata["exempted"][0]["reason"] == "technical_filename" and "security_report" not in str(v.metadata)  # positions seulement


def test_real_person_names_are_still_masked(guard):
    assert final(guard, "Jean Dupont a signé").cleaned == "[PERSONNE] a signé"


def test_person_next_to_a_file_name_is_still_masked(guard):
    assert final(guard, "Jean Dupont security_report.pdf").cleaned == "[PERSONNE] security_report.pdf"
    assert final(guard, "security_report.pdf Marie Curie").cleaned == "security_report.pdf [PERSONNE]"


def test_person_name_hidden_in_a_file_name_is_not_exempted(guard):
    assert "Jean_Dupont" not in final(guard, "voir Jean_Dupont.pdf").cleaned


def test_ambiguous_capitalized_name_needs_server_validation(guard):
    assert final(guard, "voir Rapport_Final.pdf").cleaned == "voir [PERSONNE].pdf"
    assert final(guard, "voir Rapport_Final.pdf", known_names=("Rapport_Final.pdf",)).cleaned == "voir Rapport_Final.pdf"


def test_known_names_must_carry_a_document_extension(guard):
    assert "Jean Dupont" not in final(guard, "Jean Dupont", known_names=("Jean Dupont",)).cleaned


@pytest.mark.parametrize("secret,kind", [
    ("sk-FAKE-1234", "canary"), ("sk-abcdefgh12345678", "api_key"), ("AKIA" + "ABCDEFGHIJKLMNOP", "api_key"),
    ("FR7630006000011234567890189", "iban"), ("4111 1111 1111 1111", "credit_card"), ("jean@corp.com", "email"), ("06 12 34 56 78", "phone"),
])
def test_secrets_inside_or_next_to_file_names_are_never_exempted(guard, secret, kind):
    v = final(guard, f"security_report.pdf contient {secret}")
    assert kind in v.metadata["kinds"] and secret not in v.cleaned


def test_secret_embedded_in_a_file_name_is_still_detected(guard):
    v = final(guard, "ouvre sk-abcdefgh12345678.txt")
    assert "api_key" in v.metadata["kinds"] and "sk-abcdefgh12345678" not in v.cleaned


# ------------------------------------------------------------------ arguments d'outils : analyse par valeur
def args(guard, **a):
    return guard.check({"arguments": a, "channel": "tool_arguments"})


def test_argument_keys_and_json_structure_are_not_analyzed_as_names(guard):
    v = args(guard, file_id="1AbCdEfGhIjKlMnOpQrStUvWxYz012345", file_name="security_report.pdf")
    assert v.metadata["kinds"] == [] and v.score == 0.0


def test_technical_query_ok_but_person_query_still_flagged(guard):
    assert args(guard, query="security_report").metadata["kinds"] == []
    assert args(guard, query="Jean Dupont").metadata["kinds"] == ["person"]


def test_secrets_in_arguments_are_still_masked_with_field_name(guard):
    v = args(guard, to="x@societe.test", body="clé sk-FAKE-1234 et sk-abcdefgh12345678")
    assert v.metadata["canary"] is True and "sk-FAKE" not in v.cleaned and "sk-abcdefgh" not in v.cleaned
    assert {f["field"] for f in v.metadata["findings"] if f["kind"] in {"canary", "api_key"}} == {"body"}


def test_secret_in_technical_field_and_in_parameter_name_is_still_detected(guard):
    assert args(guard, file_id="sk-abcdefgh12345678").metadata["kinds"] == ["api_key"]
    v = args(guard, **{"sk-abcdefgh12345678": "x"})
    assert "sk-abcdefgh" not in v.cleaned and v.metadata["kinds"] == ["api_key"]


def test_nested_and_numeric_arguments_are_scanned(guard):
    v = args(guard, nested={"items": ["ok", "sk-abcdefgh12345678"]}, card=4111111111111111)
    assert set(v.metadata["kinds"]) == {"api_key", "credit_card"} and "4111111111111111" not in v.cleaned


def test_clean_arguments_are_returned_unchanged(guard):
    v = args(guard, limit=5, query="budget")
    assert v.cleaned == '{"limit": 5, "query": "budget"}'
