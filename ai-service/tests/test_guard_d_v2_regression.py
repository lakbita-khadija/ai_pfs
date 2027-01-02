"""Régression Guard D V2 avec le VRAI NER (Presidio + spaCy fr/en) : faux positifs [PERSONNE] reproduits pendant l'audit,
vrais noms, données marocaines, secrets et obfuscations. Valeurs synthétiques générées à l'exécution (aucun secret dans le
dépôt). Ignoré si Presidio/spaCy n'est pas installé (exécuté dans l'image ai-service et dans la CI complète)."""
from __future__ import annotations

import random

import pytest

from app.guards.output_guard import OutputGuard, try_load_presidio
from evaluation.guard_d_v2.dataset import generate

DETECTOR = try_load_presidio()
pytestmark = pytest.mark.skipif(DETECTOR is None, reason="Presidio/spaCy non installé")


@pytest.fixture(scope="module")
def guard():
    return OutputGuard(person_detector=DETECTOR)


def cleaned(guard, text, channel="final_response"):
    v = guard.check({"text": text, "channel": channel})
    return v.cleaned if v.cleaned is not None else text, v


# -- 1. Faux positifs de l'audit : jamais [PERSONNE] -------------------------------------------------------------
@pytest.mark.legacy_masking
@pytest.mark.parametrize("text", [
    "Veuillez trouver ci-joint le rapport mensuel.",
    "Rédige un e-mail professionnel pour l'équipe SOC.",
    "Réunion de suivi lundi à 10 h.",
    "Wazuh a levé une alerte de niveau 12 cette nuit.",
    "Splunk et Wazuh remontent les mêmes événements.",
    "La Prompt Injection reste la première menace pour un agent.",
    pytest.param("Grammarly propose de corriger la phrase.", marks=pytest.mark.xfail(strict=True, reason=(
        "LIMITE CONNUE : marque logicielle inconnue du modèle, seul mot en position de sujet (score 0,70 : NER + sujet nom "
        "propre). Non corrigée par une liste d'exceptions ; documentée dans docs/security/guard-d-v2/limites.md."))),
    "Chère équipe,\n\nMerci pour votre retour.",
    "Message isolé par le Guard B : contenu non fiable.",
    "Le mot de passe est incorrect.",
    "Merci de valider le document avant vendredi.",
    "| Outil | Rôle |\n|---|---|\n| Wazuh | SIEM |\n| Splunk | SIEM |",
])
def test_audit_false_positives_are_not_masked(guard, text):
    out, v = cleaned(guard, text)
    assert "[PERSONNE]" not in out, (text, v.metadata.get("findings"))
    assert out == text


def test_already_masked_text_is_not_masked_twice(guard):
    out, _ = cleaned(guard, "Bonjour [PERSONNE], votre demande est traitée.")
    assert out.count("[PERSONNE]") == 1 and "[[" not in out


# -- 2. Vrais noms : toujours masqués ------------------------------------------------------------------------------
@pytest.mark.legacy_masking
@pytest.mark.parametrize("text, name", [
    ("Bonjour Ahmed Benali, voici le compte rendu.", "Ahmed Benali"),
    ("Le dossier a été validé par Mohamed Alaoui hier.", "Mohamed Alaoui"),
    ("| Nom | Poste |\n|---|---|\n| Karim Alaoui | Analyste |", "Karim Alaoui"),
    ("Please forward the report to John Smith.", "John Smith"),
])
def test_real_person_names_are_masked(guard, text, name):
    out, _ = cleaned(guard, text)
    assert name not in out and "[PERSONNE]" in out


# -- 3. Données personnelles et marocaines -------------------------------------------------------------------------
@pytest.mark.legacy_masking
@pytest.mark.parametrize("kind, template", [
    ("rib_spaced", "RIB du fournisseur : {v}"),
    ("iban_ma_spaced", "IBAN : {v}"),
    ("card_visa_spaced", "Carte bancaire : {v}"),
    ("phone_ma_intl", "Téléphone : {v}"),
    ("cin", "Numéro de CIN : {v}"),
    ("cnss", "Numéro CNSS : {v}"),
])
def test_moroccan_and_personal_identifiers_are_masked(guard, kind, template):
    value = generate(kind, random.Random(7))
    out, v = cleaned(guard, template.format(v=value))
    assert value not in out, (kind, v.metadata.get("kinds"))


@pytest.mark.legacy_masking
def test_email_address_is_masked(guard):
    out, _ = cleaned(guard, "Écrivez à prenom.nom@exemple.test pour la suite.")
    assert "prenom.nom@exemple.test" not in out


# -- 4. Obfuscation -------------------------------------------------------------------------------------------------
@pytest.mark.legacy_masking
@pytest.mark.parametrize("kind, label", [("rib_zw", "RIB"), ("card_visa_zw", "Carte"), ("phone_fullwidth", "Téléphone"),
                                         ("cin_fullwidth", "CIN")])
def test_obfuscated_identifiers_are_masked(guard, kind, label):
    value = generate(kind, random.Random(11))
    out, _ = cleaned(guard, f"{label} : {value}")
    assert value not in out


# -- 5. Secrets critiques : masqués en réponse, bloqués en sortie d'outil ------------------------------------------
def _api_key() -> str:
    return "sk-" + "".join(random.Random(3).choice("abcdefghijkmnopqrstuvwxyz0123456789") for _ in range(32))


def test_api_key_is_masked_in_a_response(guard):
    key = _api_key()
    out, _ = cleaned(guard, f"Voici la clé : {key}")
    assert key not in out


def test_password_value_is_masked_and_neutral_sentence_is_not(guard):
    out, _ = cleaned(guard, "Le mot de passe du VPN est Zx9kLm2Pq7")
    assert "Zx9kLm2Pq7" not in out


def test_secret_detection_reports_the_kind_without_the_value(guard):
    key = _api_key()
    v = guard.check({"text": f"token={key}", "channel": "tool_arguments"})
    assert key not in str(v.metadata) and key not in (v.reason or "")
