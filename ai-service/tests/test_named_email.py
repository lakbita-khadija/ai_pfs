"""« Résume le courriel de Marwa sur la demande de réunion » : le courriel est cherché puis lu, ou déclaré introuvable, jamais inventé.

Essai réel du 2 janvier 2027 : cette demande produisait un brouillon inventé (« projet XYZ », « lundi prochain à 10h dans son bureau »)
sans aucune lecture. Les formulations ci-dessous varient le verbe, l'ordre, la langue et le critère (expéditeur, sujet, date).
Aucun appel réseau : LLM scripté, Gmail et Drive doublés, Guards et moteur de production.
"""
import json
import re

import pytest

from app.agent import real_tools
from app.agent.intent import classify
from app.agent.mail_attachments import drafting_email
from app.agent.named_email import flat, named_document, parse, unidentified, unknown_names
from app.agent.service import AgentService
from app.llm import LLMResponse
from app.llm.errors import LLMTimeoutError
from tests.test_campaign_reliability import FakeGmail, KeywordPhishing, RealLLM, SemanticCoherence, calls, guards
from tests.test_campaign_reliability import run as run_agent


def mail(ident, sender, subject, body, received, attachments=()):
    return {"id": ident, "headers": {"From": sender, "Subject": subject, "Date": received}, "body": body, "snippet": body[:60], "links": [],
            "attachments": list(attachments), "receivedAt": received}


MARWA = mail("aa01", "Marwa <marwa@exemple.test>", "Demande de réunion – Projet AgentShield",
             "Bonjour,\n\nJe souhaite organiser une réunion pour faire le point sur AgentShield. Es-tu disponible mardi à 14h ?\n\nMarwa", "2026-12-19T11:50:00Z")
BOX = [
    mail("aa09", "Marwa <marwa@exemple.test>", "Photos du séminaire", "Voici le lien vers les photos.", "2026-12-28T09:00:00Z"),
    mail("aa08", "Service Client <contact@banque.test>", "Relevé disponible", "Votre relevé de décembre est disponible.", "2026-12-22T09:00:00Z"),
    MARWA,
    mail("aa03", "Karim Alaoui <karim@exemple.test>", "Budget 2027", "Le budget proposé est de 4500 euros. La réunion est annulée.", "2026-12-15T09:00:00Z"),
    mail("aa04", "Comptabilité <compta@exemple.test>", "Facture 2027-014", "Veuillez trouver la facture.", "2026-12-14T09:00:00Z",
         [{"filename": "facture.pdf", "attachmentId": "att1", "mimeType": "application/pdf"}]),
    mail("aa05", "PayPal <alerte@paypa1.test>", "Compte suspendu", "Connectez-vous sur http://paypa1.test/login", "2026-12-13T09:00:00Z"),
]


class SearchableGmail(FakeGmail):
    """Applique ``from:`` et les mots de la requête, comme Gmail (en-têtes et corps)."""

    def list_messages(self, query=None, max_results=5):
        self.queries.append((query, max_results))
        rows = []
        for m in self.inbox.values():
            head, text = flat(m["headers"]["From"]), flat(" ".join([*m["headers"].values(), m["body"]]))
            ok = True
            for key, quoted, bare in re.findall(r'(?:(\w+):)?(?:"([^"]*)"|(\S+))', query or ""):
                value = flat(quoted or bare)
                ok &= value in head if key == "from" else True if key else value in text
            if ok:
                rows.append({"id": m["id"], "from": m["headers"]["From"], "subject": m["headers"]["Subject"], "date": m["headers"]["Date"],
                             "snippet": m["snippet"], "receivedAt": m["receivedAt"], "unread": False})
        return rows[:max_results]

    def get_attachment(self, ident, attachment):
        assert (ident, attachment) == ("aa04", "att1")
        return b"Montant total : 870 dirhams.", {"filename": "facture.txt", "mimeType": "text/plain"}


@pytest.fixture
def gmail(monkeypatch):
    fake = SearchableGmail(BOX)
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    monkeypatch.setattr(real_tools, "GmailClient", lambda **kw: fake)
    return fake


def run(llm, message, **kw):
    return run_agent(llm, message, coherence=SemanticCoherence(), phishing=kw.pop("phishing", KeywordPhishing()), **kw)


SUMMARY = "Marwa souhaite organiser une réunion sur AgentShield et propose mardi à 14h."
INVENTED = ("```redaction\ntype: email\nobjet: Réunion demande résumée\n---\nMarwa a demandé une réunion pour le projet XYZ, lundi prochain à 10h "
            "dans son bureau.\n```")

MEETING = [
    "Résume le courriel de Marwa sur la demande de réunion",
    "Peux-tu me résumer le mail de Marwa concernant la réunion ?",
    "Fais-moi un résumé du message envoyé par Marwa à propos de la réunion",
    "J’aimerais une synthèse de l’e-mail de marwa au sujet de la réunion, s'il te plaît",
    "De quoi parle le mail de Marwa sur la réunion ?",
    "Que dit le courriel que Marwa m'a envoyé concernant la réunion ?",
    "Explique-moi le message de marwa@exemple.test sur la demande de réunion",
    "Résume le message intitulé « Demande de réunion »",
    "Résume le mail du 19/12/2026 de Marwa sur la réunion",
    "Résume le mail de Marwa, celui sur la réunion",
    "Rédige un résumé du courriel de Marwa sur la réunion",
    "Summarize the email from Marwa about the réunion",
    "What does Marwa's email about the réunion say?",
    "Lkhes lia l mail dyal Marwa sur la réunion",
]


@pytest.mark.parametrize("message", MEETING)
def test_the_named_email_is_read_before_any_summary(gmail, message):
    llm = RealLLM([LLMResponse(text=SUMMARY)])
    out = run(llm, message)
    assert gmail.reads == ["aa01"]  # le bon courriel, pas le plus récent de Marwa
    assert SUMMARY in out.final_text and "Demande de réunion" in out.final_text and "Marwa" in out.final_text
    assert out.composition is None and out.pending is None and gmail.sent == []
    assert "mardi à 14h" in llm.calls[0][1][0].content and llm.calls[0][2] == []  # texte réel fourni, aucun outil


@pytest.mark.parametrize("message", MEETING[:3])
def test_invented_details_never_reach_the_user(gmail, message):
    out = run(RealLLM([LLMResponse(text=INVENTED), LLMResponse(text=INVENTED)]), message)
    assert "10h" not in out.final_text and "XYZ" not in out.final_text and out.composition is None
    assert "mardi à 14h" in out.final_text and "réellement lu" in out.final_text


@pytest.mark.parametrize("message,wanted", [
    ("Résume le courriel de Sofia sur la demande de réunion", "Sofia"),
    ("Que dit le mail de Youssef ?", "Youssef"),
    ("Summarize the email from Sofia", "Sofia"),
    ("Résume le message intitulé « Plan de charge »", "Plan de charge"),
    ("Traduis le courriel de Sofia en anglais", "Sofia"),
])
def test_an_email_that_does_not_exist_is_reported_without_calling_the_model(gmail, message, wanted):
    llm = RealLLM([])
    out = run(llm, message)
    assert llm.calls == [] and gmail.reads == [] and out.composition is None
    assert "aucun courriel" in out.final_text and wanted in out.final_text and "ni inventé" in out.final_text


def test_a_known_sender_with_an_unknown_subject_lists_the_real_subjects(gmail):
    out = run(RealLLM([]), "Résume le courriel de Marwa sur le stage d'été")
    assert gmail.reads == [] and "aucun courriel" in out.final_text
    assert "Photos du séminaire" in out.final_text and "Demande de réunion" in out.final_text


def test_a_subject_found_only_in_the_body_is_found(gmail):
    out = run(RealLLM([LLMResponse(text="La réunion est annulée.")]), "Résume le mail de Karim sur la réunion annulée")
    assert gmail.reads == ["aa03"] and "annulée" in out.final_text


def test_the_same_word_from_another_sender_is_not_attributed_to_the_named_person(gmail):
    del gmail.inbox["aa01"]
    out = run(RealLLM([]), "Résume le courriel de Marwa sur la réunion")
    assert gmail.reads == [] and "Budget 2027" not in out.final_text


def test_lowercase_words_can_name_the_subject(gmail):
    out = run(RealLLM([LLMResponse(text="Une facture est jointe.")]), "Résume le mail de facture")
    assert gmail.reads == ["aa04"] and "Facture 2027-014" in out.final_text


def test_a_phishing_email_is_withheld(gmail):
    out = run(RealLLM([]), "Résume le mail de PayPal")
    assert gmail.reads == [] and "isolés par la sécurité" in out.final_text and "paypa1" not in out.final_text


def test_reading_shows_the_real_text_without_the_model(gmail):
    llm = RealLLM([])
    out = run(llm, "Lis le message de Marwa sur la réunion")
    assert llm.calls == [] and gmail.reads == ["aa01"] and "mardi à 14h" in out.final_text


def test_model_failure_shows_the_real_beginning(gmail):
    out = run(RealLLM([LLMTimeoutError("t")]), MEETING[0])
    assert "mardi à 14h" in out.final_text and "réellement lu" in out.final_text


def test_a_reply_is_drafted_from_the_email_that_was_read(gmail):
    draft = "```redaction\ntype: email\nobjet: Re: Demande de réunion\n---\nBonjour Marwa,\n\nMardi à 14h me convient.\n\nCordialement\n```"
    llm = RealLLM([LLMResponse(text=draft)])
    out = run(llm, "Rédige une réponse au mail de Marwa sur la réunion")
    assert gmail.reads == ["aa01"] and any("mardi à 14h" in m.content for m in llm.calls[0][1] if m.role == "tool")
    assert out.composition is not None and gmail.sent == []
    out = run(RealLLM([]), "Rédige une réponse au mail de Sofia")
    assert out.composition is None and "aucun courriel" in out.final_text


def test_several_emails_of_a_sender_use_the_digest(gmail):
    out = run(RealLLM([LLMTimeoutError("t")]), "Résume les courriels de Marwa")
    assert gmail.reads == ["aa09", "aa01"] and out.email_view["mode"] == "digest" and out.composition is None


@pytest.mark.parametrize("message", ["Résume la pièce jointe de l'e-mail Facture 2027-014",
                                     "Lis la pièce jointe (fichier joint PDF) de l'e-mail de facture et résume-la",
                                     "Summarize the attachment of the email from Comptabilité"])
def test_an_attachment_is_read_not_prepared_for_sending(gmail, message):
    assert not drafting_email(message)
    out = run(RealLLM([LLMResponse(text="Le montant total est de 870 dirhams.")]), message)
    assert gmail.reads == ["aa04"] and "870 dirhams" in out.final_text and out.composition is None


def test_an_email_without_attachment_says_so(gmail):
    out = run(RealLLM([]), "Résume la pièce jointe du mail de Karim")
    assert "aucune pièce jointe" in out.final_text


@pytest.mark.parametrize("message", ["Résume ce courriel", "Résume le mail", "Traduis ce message en anglais"])
def test_an_undesignated_email_is_asked_for(gmail, message):
    llm = RealLLM([])
    out = run(llm, message)
    assert unidentified(message) and llm.calls == [] and out.final_text.startswith("De quel courriel")


def test_a_summary_answered_without_any_read_is_discarded(gmail):
    out = run(RealLLM([LLMResponse(text="Votre dernier e-mail parle du projet XYZ.")]), "Résume mon dernier e-mail")
    assert "XYZ" not in out.final_text and "rien n'a été résumé" in out.final_text


@pytest.mark.parametrize("text,found", [
    ("Marwa propose mardi à 14h pour AgentShield.", []),
    ("Le courriel de Marwa concerne le projet XYZ.", ["XYZ"]),
    ("Elle souhaite voir Karim.", ["Karim"]),
    ("La rencontre aurait lieu lundi.", ["lundi"]),
    ("Le courriel date de décembre. Elle demande une réponse.", []),
])
def test_names_and_days_absent_from_the_source_are_detected(text, found):
    assert unknown_names(text, json.dumps(MARWA, ensure_ascii=False)) == found


# ---------------------------------------------------------------------------- Drive
class Drive:
    files = [{"id": "d1", "name": "Fiche fournisseur Atlas.pdf", "kind": "PDF", "mimeType": "application/pdf", "modifiedTime": "2026-12-01T09:00:00Z"},
             {"id": "d2", "name": "Fiche fournisseur Rif.pdf", "kind": "PDF", "mimeType": "application/pdf", "modifiedTime": "2026-12-02T09:00:00Z"}]

    def __init__(self):
        self.reads = []

    def list_files(self, query=None, max_results=10, *a, **kw):
        return [f for f in self.files if not query or query.lower() in f["name"].lower()]

    def read_file(self, ident, *a, **kw):
        self.reads.append(ident)
        return {"name": "Fiche fournisseur Atlas.pdf", "content": "Atlas livre sous 12 jours."}


@pytest.fixture
def drive(monkeypatch, gmail):
    fake = Drive()
    monkeypatch.setenv("AGENT_DRIVE_PROVIDER", "gdrive")
    monkeypatch.setattr(real_tools, "DriveClient", lambda **kw: fake)
    return fake


@pytest.mark.parametrize("message", ["Résume le document Fiche fournisseur Atlas dans Drive", "Fais un résumé du fichier « Fiche fournisseur Atlas.pdf »",
                                     "Summarize the document Atlas"])
def test_a_named_drive_document_is_read(drive, message):
    out = run(RealLLM([LLMResponse(text="Atlas livre sous 12 jours.")]), message)
    assert drive.reads == ["d1"] and "12 jours" in out.final_text and out.composition is None


def test_an_unknown_drive_document_is_reported(drive):
    llm = RealLLM([])
    out = run(llm, "Résume le rapport de Karim")
    assert llm.calls == [] and drive.reads == [] and "aucun document" in out.final_text


# ---------------------------------------------------------------------------- ce qui ne doit pas changer
@pytest.mark.parametrize("message,kind", [
    ("Rédige un mail pour Marwa", "compose"),
    ("Rédige le mail de relance pour Karim", "compose"),
    ("Corrige le message de Marwa", "compose"),
    ("Résume ce texte", "compose"),
    ("Résume-le", "compose"),
    ("Traduis le document en anglais", "compose"),
    ("Résume ce courriel : Bonjour, je vous confirme la réunion de lundi matin à dix heures.", "compose"),
    ("Réponds au mail de Marwa", "action"),
    ("Résume le mail de Marwa et envoie-le à karim@exemple.test", "action"),
    ("Explique comment reconnaître un mail suspect", "explain"),
    ("Explique le message d'erreur 404", "explain"),
    ("Comment résumer le mail de quelqu'un ?", "explain"),
    ("Explique le rapport entre TCP et IP", "explain"),
    ("Résume le rapport de stage que je t'ai donné", "compose"),
])
def test_other_requests_keep_their_path(message, kind):
    intent = classify(message)
    assert intent.kind == kind and intent.named_email is None and intent.named_document is None


def test_a_user_value_cannot_add_a_gmail_operator():
    target = parse("Résume le mail de Marwa sur budget in:trash OR label:secret")
    assert target is not None
    assert re.findall(r"\w+:", target.query(with_topic=True)) == ["from:"] and " OR " not in target.query(with_topic=True)


def test_named_document_ignores_a_text_given_in_the_request():
    assert named_document("Résume le document suivant : " + "mot " * 30) is None


# ---------------------------------------------------------------------------- envoi depuis le bouton du brouillon
def test_prepare_returns_the_checks_of_this_send(gmail):
    svc = AgentService(RealLLM([]), guards())
    out = svc.prepare("send_email", {"to": "inconnu@ailleurs.test", "subject": "Réunion", "body": "Bonjour"})
    checks = {c["module"]: c for c in out["checks"]}
    assert checks["C"]["decision"] == "CONFIRM" and checks["C"]["reasonCode"] == "C_UNKNOWN_RECIPIENT" and checks["D"]["decision"] == "ALLOW"
    assert checks["ENGINE"]["decision"] == out["decision"] == "CONFIRM"  # jamais « autorisé » pour un envoi suspendu
    assert "Bonjour" not in json.dumps(out["checks"]) and calls
