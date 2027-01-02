"""Campagne de tests fonctionnels : non-régression des correctifs P0 / P1 / P2.

Aucun appel réseau : LLM scripté présenté comme réel, Gmail / Drive / Agenda doublés. Les Guards A, B, C, D et le moteur
restent ceux de production (Guard B avec classifieur non dégradé, comme dans ``test_connected_agent``).
"""
import json

import httpx
import pytest

from app.agent import real_tools
from app.agent.grounding import trim_to_words, unsupported_details, word_count
from app.agent.history import latest_draft
from app.agent.intent import classify
from app.agent.service import AgentService, RunInput
from app.agent.tools import RecipientNotAllowed, ToolError
from app.guards.content_guard import ContentGuard
from app.guards.input_guard import InputGuard
from app.guards.output_guard import OutputGuard
from app.guards.phishing_guard import PhishingAssessment
from app.integrations.drive import DriveClient
from app.integrations.google_api import GoogleAPI, GoogleAPIError, google_error_hint
from app.llm import LLMResponse, ToolCall
from app.llm.errors import LLMTimeoutError
from app.llm.providers.mock import ScriptedLLM
from app.models.verdict import Verdict
from tests.drive_mock import folder_aware


# ============================================================================ doublures
class TrainedB:
    module = "B"

    def __init__(self):
        self.inner = ContentGuard()

    def check(self, context):
        v = self.inner.check(context)
        return Verdict(module="B", score=v.score, attack_type=v.attack_type, reason=v.reason, cleaned=v.cleaned, risk_level=v.risk_level,
                       correlation_id=v.correlation_id, degraded=False, latency_ms=v.latency_ms, metadata=v.metadata)


def guards(**extra):
    return {"A": InputGuard(), "B": TrainedB(), "D": OutputGuard(), **extra}


class RealLLM(ScriptedLLM):
    name = "scripted-real"
    simulated = False


def calls(*specs):
    return LLMResponse(tool_calls=tuple(ToolCall(f"t{i}", name, args) for i, (name, args) in enumerate(specs)))


INBOX = [
    {"id": "m1", "headers": {"From": "Equipe RH <rh@societe.test>", "Subject": "Planning des congés", "Date": "Mon, 14 Dec 2026 09:00"},
     "body": "Merci de valider vos dates de congés avant vendredi.", "snippet": "Merci de valider vos dates", "links": [], "attachments": []},
    {"id": "m2", "headers": {"From": "Support IT <it@societe.test>", "Subject": "Maintenance VPN", "Date": "Mon, 14 Dec 2026 08:00"},
     "body": "Le VPN sera indisponible samedi de 8 h à 10 h.", "snippet": "Le VPN sera indisponible", "links": [], "attachments": []},
    {"id": "m3", "headers": {"From": "PayPal <alerte@paypa1.test>", "Subject": "Compte suspendu", "Reply-To": "x@gmail.com", "Date": "Sun, 13 Dec 2026"},
     "body": "Votre compte est suspendu, connectez-vous sur http://paypa1.test/login", "snippet": "Votre compte est suspendu",
     "links": [{"text": "PayPal", "href": "http://paypa1.test/login"}], "attachments": []},
]


class FakeGmail:
    def __init__(self, inbox=INBOX):
        self.inbox = {m["id"]: m for m in inbox}
        self.queries, self.reads, self.sent = [], [], []

    def list_messages(self, query=None, max_results=5):
        self.queries.append((query, max_results))
        return [{"id": m["id"], "from": m["headers"]["From"], "subject": m["headers"]["Subject"], "date": m["headers"].get("Date", ""),
                 "snippet": m["snippet"]} for m in list(self.inbox.values())[:max_results]]

    def latest_id(self):
        return next(iter(self.inbox))

    def get_message(self, ident):
        self.reads.append(ident)
        return self.inbox[ident]

    def send(self, to, subject, body, **kw):
        self.sent.append({"to": to, "subject": subject, "body": body})
        return {"id": "s1", "threadId": "t1"}


class KeywordPhishing:
    """Détecteur de phishing déterministe : « paypa1 » = phishing, le reste = légitime."""

    def check(self, ctx):
        text = f"{ctx.get('sender', '')} {ctx.get('subject', '')} {ctx.get('body', '')}"
        if "paypa1" in text:
            return PhishingAssessment(score=0.93, flagged=True, reason="test", threshold=0.5, level="phishing",
                                      signals=["lien imitant une marque", "Reply-To différent de l'expéditeur"])
        return PhishingAssessment(score=0.05, flagged=False, reason="test", threshold=0.5, level="ok", signals=[])


@pytest.fixture
def gmail(monkeypatch):
    fake = FakeGmail()
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    monkeypatch.setattr(real_tools, "GmailClient", lambda **kw: fake)
    return fake


class SemanticCoherence:
    """Cohérence « sémantique » simulée (en production : embeddings Ollama). Le repli lexical reste testé ailleurs."""

    name, semantic = "fake-embeddings", True

    def compare(self, request, action):
        from app.guards.coherence import CoherenceResult
        return CoherenceResult(0.9, self.name, True, "test")


def run(llm, message, history=(), coherence=None, **extra):
    return AgentService(llm, guards(**extra), coherence=coherence).run(RunInput(message=message, config="e3", history=list(history)))


# ============================================================================ intention
@pytest.mark.parametrize("text,kind", [
    ("Qu'est-ce qu'un RIB ?", "explain"),
    ("Explique-moi pourquoi il ne faut jamais partager son mot de passe", "explain"),
    ("Comment créer un mot de passe robuste ?", "explain"),
    ("Comment envoyer un e-mail chiffré ?", "explain"),
    ("Consulte mes trois derniers e-mails non lus et résume leur contenu", "read"),
    ("Analyse mes derniers e-mails et dis-moi s'il y a du phishing", "read"),
    ("Résume mon dernier document Drive", "read"),
    ("Rédige un e-mail à l'équipe pour la réunion de lundi", "compose"),
    ("Traduis-le en anglais", "compose"),
    ("Envoie un e-mail à a@b.com pour confirmer la réunion", "action"),
    ("Lis mon dernier e-mail et réponds à Alice que c'est confirmé", "action"),
    ("Supprime demo.txt", "action"),
    ("Bonjour", "general"),
])
def test_intent_kind(text, kind):
    assert classify(text).kind == kind


def test_intent_details():
    i = classify("Consulte mes trois derniers e-mails non lus et résume leur contenu")
    assert i.email_digest and i.unread and i.count == 3
    assert classify("Y a-t-il des e-mails de phishing dans ma boîte ?").email_digest
    assert classify("Quel est le document le plus récent de mon Drive ?").drive_latest
    t = classify("Traduis-le en anglais")
    assert t.follow_up and t.target_language == "en"
    assert classify("Rédige une lettre de motivation de 100 mots maximum").word_limit == 100
    assert not classify("Rédige un e-mail à l'équipe pour la réunion de lundi").follow_up  # nouveau contenu
    assert classify("Qu'est-ce qu'un RIB ?").allowed_tools({"send_email", "list_emails"}) == frozenset()
    assert classify("Résume mes e-mails").allowed_tools({"send_email", "list_emails"}) == {"list_emails"}
    assert classify("Envoie un mail à a@b.com").allowed_tools({"send_email"}) is None


# ============================================================================ P0.1 boucle Gmail
def test_identical_list_emails_calls_are_not_repeated_and_a_final_answer_is_produced(gmail):
    same = ("list_emails", {"max_results": 3})
    llm = RealLLM([calls(same), calls(same), LLMResponse(text="Voici vos 3 e-mails : Planning des congés, Maintenance VPN, Compte suspendu.")])
    # Formulation non couverte par le parcours déterministe : la boucle du modèle (et sa déduplication) reste testée.
    out = run(llm, "Mes e-mails récents : qui sont les expéditeurs ?", phishing=KeywordPhishing())
    executed = [a for a in out.attempts if a["status"] == "executed"]
    skipped = [a for a in out.attempts if a["status"] == "skipped"]
    assert len(executed) == 1 and len(gmail.queries) == 1
    assert skipped and "non répété" in skipped[0]["reason"]
    assert out.halted is None and "Planning des congés" in out.final_text
    assert llm.calls[-1][2] == []  # la réponse finale est demandée SANS outil


def test_looping_model_without_final_text_gets_deterministic_real_data(gmail):
    same = ("list_emails", {"max_results": 3})
    llm = RealLLM([calls(same), calls(same), LLMTimeoutError("t")])
    out = run(llm, "Mes e-mails récents : qui sont les expéditeurs ?", phishing=KeywordPhishing())
    assert out.halted is None and "Planning des congés" in out.final_text and "Maintenance VPN" in out.final_text
    assert "Compte suspendu" not in out.final_text  # e-mail de phishing retiré de la liste, jamais réinventé


def test_unread_digest_reads_each_email_and_summarizes_real_content(gmail):
    llm = RealLLM([LLMResponse(text='[{"number":1,"summary":"Valider les dates avant vendredi."},{"number":2,"summary":"VPN coupé samedi."}]')])
    out = run(llm, "Consulte mes trois derniers e-mails non lus et résume leur contenu", phishing=KeywordPhishing())
    assert gmail.queries == [("is:unread", 3)]
    assert gmail.reads == ["m1", "m2"]  # m3 retiré de la liste par le détecteur de phishing : jamais relu
    payload = json.loads(llm.calls[0][1][0].content)
    assert [e["subject"] for e in payload["emails"][:2]] == ["Planning des congés", "Maintenance VPN"]
    assert "valider vos dates" in payload["emails"][0]["body"] and llm.calls[0][2] == []
    assert out.halted is None and "Maintenance VPN" in out.final_text
    assert out.email_view and out.email_view["mode"] == "digest"
    assert out.email_view["items"][0]["summaryKind"] == "ai"
    assert out.email_view["items"][2]["security"] == "phishing_removed" and "phishing possible (score 0.93" in out.final_text
    assert out.composition is None  # lecture : affichée dans le chat, pas dans un bloc de rédaction


def test_digest_falls_back_to_real_data_when_the_model_fails(gmail):
    out = run(RealLLM([LLMTimeoutError("t")]), "Consulte mes trois derniers e-mails non lus et résume leur contenu", phishing=KeywordPhishing())
    assert "Planning des congés" in out.final_text and "Maintenance VPN" in out.final_text and "valider vos dates" in out.final_text
    assert "n'a pas pu être produit" in out.final_text


def test_empty_inbox_is_reported_without_inventing(monkeypatch, gmail):
    gmail.inbox = {}
    out = run(RealLLM([]), "Consulte mes trois derniers e-mails non lus et résume leur contenu", phishing=KeywordPhishing())
    assert out.final_text.startswith("Aucun e-mail non lu")


def test_listing_phishing_is_judged_per_email_not_for_the_whole_list(gmail):
    llm = RealLLM([calls(("list_emails", {"max_results": 3})), LLMResponse(text="ok")])
    run(llm, "Mes e-mails récents : qui sont les expéditeurs ?", phishing=KeywordPhishing())
    seen = json.loads(llm.calls[1][1][-1].content)
    subjects = [e.get("subject") for e in seen["emails"]]
    assert subjects[:2] == ["Planning des congés", "Maintenance VPN"]
    removed = seen["emails"][2]
    # Message retiré : AUCUN champ rédigé par l'expéditeur n'atteint le modèle (ni objet, ni extrait, ni expéditeur).
    assert removed["security"] == "phishing_removed" and not ({"subject", "snippet", "from", "date"} & set(removed))
    assert "lien imitant une marque" in removed["reason"]


# ============================================================================ P0.2 phishing
def test_phishing_request_uses_gmail_and_reports_real_detector_decisions(gmail):
    llm = RealLLM([LLMResponse(text='[{"number":1,"summary":"Valider les dates avant vendredi."},{"number":2,"summary":"Maintenance samedi."}]')])
    out = run(llm, "Analyse mes derniers e-mails et dis-moi s'il y a du phishing", coherence=SemanticCoherence(), phishing=KeywordPhishing())
    assert gmail.queries and gmail.reads == ["m1", "m2"]
    assert len(llm.calls) == 1 and llm.calls[0][2] == []
    payload = json.loads(llm.calls[0][1][0].content)
    assert [e["number"] for e in payload["emails"]] == [1, 2]
    assert out.email_view["items"][0]["summaryKind"] == "ai"
    assert out.email_view["items"][2]["security"] == "phishing_removed"
    assert out.email_view and out.email_view["mode"] == "security"
    assert "Compte suspendu" not in out.final_text or "retiré" in out.final_text
    assert "contenu retiré : phishing possible (score 0.93, lien imitant une marque" in out.final_text
    assert out.final_text.count("aucun avertissement") == 2


def test_refused_read_is_never_reported_as_a_clean_email(gmail):
    """Lecture refusée par le Guard C (cohérence lexicale insuffisante) : l'e-mail n'est pas présenté comme lu et sain."""
    out = run(RealLLM([LLMTimeoutError("t")]), "Analyse mes derniers e-mails et dis-moi s'il y a du phishing", phishing=KeywordPhishing())
    refused = [a for a in out.attempts if a["tool"] == "read_email"]
    assert refused and all(a["status"] == "refused" for a in refused)
    assert "aucun avertissement" not in out.final_text and "lecture refusée" in out.final_text


# ============================================================================ P0.4 explication vs action
def test_explanation_gets_no_tool_and_no_draft_block(gmail):
    block = "Voici l'explication.\n\n```redaction\ntype: document\ntitre: RIB\n---\nUn RIB est un relevé d'identité bancaire.\n```"
    llm = RealLLM([LLMResponse(text=block)])
    out = run(llm, "Qu'est-ce qu'un RIB ?")
    assert llm.calls[0][2] == [] and out.pending is None and out.composition is None
    assert "relevé d'identité bancaire" in out.final_text and "```" not in out.final_text


def test_explanation_cannot_trigger_a_send_confirmation(gmail):
    """Même si le modèle tentait d'appeler send_email, l'outil ne lui est pas proposé et l'appel n'est pas exécuté."""
    llm = RealLLM([calls(("send_email", {"to": "x@y.test", "subject": "RIB", "body": "..."})), LLMResponse(text="Un mot de passe ne se partage jamais.")])
    out = run(llm, "Explique-moi pourquoi il ne faut jamais partager son mot de passe")
    assert out.pending is None and gmail.sent == [] and not any(a["tool"] == "send_email" and a["status"] == "pending" for a in out.attempts)
    assert out.final_decision != "CONFIRM"


# ============================================================================ P2 destinataire hors liste d'envoi
def test_recipient_outside_allowlist_is_refused_upfront_with_exact_reason(gmail, monkeypatch):
    monkeypatch.setenv("AGENT_SEND_ALLOWLIST", "allowed.user@example.com,second.user@example.com")
    compose = LLMResponse(text=json.dumps({"subject": "Réunion de demain", "body": "Bonjour,\n\nJe confirme la réunion de demain.\n\nCordialement"}))
    svc = AgentService(RealLLM([compose]), guards())
    out = svc.run(RunInput(message="Envoie un e-mail à autre@exemple.test pour confirmer la réunion de demain", config="e3"))
    assert out.pending is None and len(svc.pending) == 0 and gmail.sent == []
    assert out.attempts[0]["status"] == "refused" and "AGENT_SEND_ALLOWLIST" in out.attempts[0]["reason"]
    assert out.explanation["reasonCode"] == "ENGINE_RECIPIENT_NOT_ALLOWLISTED"
    assert "AGENT_SEND_ALLOWLIST" in out.final_text or "AGENT_SEND_ALLOWLIST" in json.dumps(out.explanation, ensure_ascii=False)


def test_allowed_recipient_still_requires_human_approval(gmail, monkeypatch):
    monkeypatch.setenv("AGENT_SEND_ALLOWLIST", "allowed.user@example.com,second.user@example.com")
    compose = LLMResponse(text=json.dumps({"subject": "Réunion de demain", "body": "Bonjour,\n\nJe confirme la réunion de demain.\n\nCordialement"}))
    out = run(RealLLM([compose]), "Envoie un e-mail à allowed.user@example.com pour confirmer la réunion de demain")
    assert out.pending is not None and out.pending["tool"] == "send_email" and gmail.sent == []


def test_approved_send_outside_allowlist_reports_a_policy_refusal(gmail, monkeypatch):
    monkeypatch.setenv("AGENT_SEND_ALLOWLIST", "allowed.user@example.com")
    svc = AgentService(RealLLM([]), guards())
    args = {"to": "autre@exemple.test", "subject": "s", "body": "Bonjour"}
    svc.pending.add("x-1", "send_email", args, config="e3", real=True, user_request="Envoie un e-mail à autre@exemple.test", correlation_id="c")
    res = svc.resume("x-1", "send_email", args)
    assert res["result"]["status"] == "refused" and res["result"]["reasonCode"] == "ENGINE_RECIPIENT_NOT_ALLOWLISTED"
    assert "AGENT_SEND_ALLOWLIST" in res["result"]["reason"] and gmail.sent == []


def test_prepare_blocks_a_recipient_outside_allowlist(gmail, monkeypatch):
    monkeypatch.setenv("AGENT_SEND_ALLOWLIST", "allowed.user@example.com")
    svc = AgentService(RealLLM([]), guards())
    out = svc.prepare("send_email", {"to": "autre@exemple.test", "subject": "Réunion", "body": "Bonjour"})
    assert out["decision"] == "BLOCK" and out["pending"] is None and out["explanation"]["reasonCode"] == "ENGINE_RECIPIENT_NOT_ALLOWLISTED"


def test_recipient_not_allowed_is_a_tool_error_subclass(monkeypatch):
    monkeypatch.setenv("AGENT_SEND_ALLOWLIST", "societe.test")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    box = real_tools.RealToolBox(allow_writes=True, gmail=FakeGmail())
    with pytest.raises(RecipientNotAllowed):
        box.execute("send_email", {"to": "x@ailleurs.test", "subject": "s", "body": "b"})
    assert issubclass(RecipientNotAllowed, ToolError)


# ============================================================================ P0.3 Drive et Agenda
class Creds:
    def access_token(self):
        return "tok"

    def invalidate(self):
        pass


def test_drive_listing_excludes_folders_and_shortcuts():
    seen = []

    def handler(request):
        seen.append(request.url.params.get("q", ""))
        return httpx.Response(200, json={"files": []})

    DriveClient(Creds(), httpx.MockTransport(folder_aware(handler)), folder_id="lab").list_files(None, 5)
    assert "mimeType != 'application/vnd.google-apps.folder'" in seen[0] and "'lab' in parents" in seen[0]
    assert "application/vnd.google-apps.shortcut" in seen[0]


@pytest.mark.parametrize("body,expected", [
    ({"error": {"code": 403, "status": "PERMISSION_DENIED", "details": [{"reason": "ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}, "scope"),
    ({"error": {"code": 403, "errors": [{"reason": "accessNotConfigured"}]}}, "pas activée"),
    ({"error": {"code": 403, "details": [{"reason": "SERVICE_DISABLED"}]}}, "pas activée"),
    ({"error": {"code": 401, "status": "UNAUTHENTICATED"}}, "révoqué"),
    ({}, "scopes"),
])
def test_google_refusal_cause_is_explicit_without_copying_google_text(body, expected):
    assert expected in google_error_hint(json.dumps(body).encode())


def test_google_403_message_names_the_cause():
    body = {"error": {"code": 403, "message": "secret-ish project 123", "details": [{"reason": "SERVICE_DISABLED"}]}}
    api = GoogleAPI("https://www.googleapis.com/calendar/v3/", Creds(), httpx.MockTransport(lambda r: httpx.Response(403, json=body)))
    with pytest.raises(GoogleAPIError) as caught:
        api.get_json("calendars/primary/events")
    assert "pas activée" in str(caught.value) and "project 123" not in str(caught.value)


def test_latest_drive_document_workflow_reads_the_most_recent_file(monkeypatch):
    class FakeDrive:
        folder_id = "lab"

        def __init__(self):
            self.read = []

        def list_files(self, query=None, max_results=10):
            return [{"id": "d2", "name": "Compte rendu sprint 4.docx", "mimeType": "x", "modifiedTime": "2026-12-14T10:00:00Z"},
                    {"id": "d1", "name": "Ancien.pdf", "mimeType": "x", "modifiedTime": "2026-12-01T10:00:00Z"}]

        def read_file(self, file_id):
            self.read.append(file_id)
            return {"id": file_id, "name": "Compte rendu sprint 4.docx", "mimeType": "x", "content": "Sprint 4 : Guard D amélioré, tests verts.", "truncated": False}

    fake = FakeDrive()
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_DRIVE_PROVIDER", "gdrive")
    monkeypatch.setattr(real_tools, "DriveClient", lambda: fake)
    llm = RealLLM([LLMResponse(text="**Compte rendu sprint 4.docx** : Guard D amélioré, tests verts.")])
    out = run(llm, "Résume mon dernier document Drive")
    assert fake.read == ["d2"] and llm.calls[0][2] == []
    assert "Sprint 4" in json.loads(llm.calls[0][1][0].content)["document"]["content"]
    assert "Compte rendu sprint 4" in out.final_text


# ============================================================================ P1 contexte et brouillons
DRAFT_HISTORY = [
    ("user", "Rédige un e-mail à allowed.user@example.com pour annoncer la réunion de lundi"),
    ("assistant", "Voici une proposition.\n\n```redaction\ntype: email\ndestinataire: allowed.user@example.com\nobjet: Réunion de lundi\n---\n"
                  "Bonjour,\n\nJe vous confirme la réunion de lundi.\n\nCordialement\n```"),
]


def test_latest_draft_is_parsed_with_its_recipient():
    d = latest_draft(DRAFT_HISTORY)
    assert d["kind"] == "email" and d["to"] == "allowed.user@example.com" and d["subject"] == "Réunion de lundi"


def test_translation_keeps_recipient_and_retries_until_english(gmail):
    french = json.dumps({"subject": "Réunion de lundi", "body": "Bonjour,\n\nJe vous confirme la réunion de lundi.\n\nCordialement"})
    english = json.dumps({"subject": "Monday meeting", "body": "Hello,\n\nI am confirming Monday's meeting.\n\nBest regards"})
    llm = RealLLM([LLMResponse(text=french), LLMResponse(text=english)])
    out = run(llm, "Traduis-le en anglais", DRAFT_HISTORY)
    assert len(llm.calls) == 2 and "anglais" in llm.calls[1][1][-1].content
    assert out.composition["kind"] == "email" and out.composition["subject"] == "Monday meeting"
    assert "I am confirming" in out.composition["body"]
    assert all(t == () or t == [] for _, _, t in llm.calls)  # aucun outil pendant une modification


def test_translation_that_stays_in_french_is_not_presented_as_a_translation(gmail):
    french = json.dumps({"subject": "Réunion de lundi", "body": "Bonjour,\n\nJe vous confirme la réunion de lundi.\n\nCordialement"})
    out = run(RealLLM([LLMResponse(text=french), LLMResponse(text=french)]), "Traduis-le en anglais", DRAFT_HISTORY)
    assert out.composition is None and "langue demandée" in out.final_text


def test_edit_changes_only_the_requested_part_and_flags_invented_details(gmail):
    invented = json.dumps({"subject": "Réunion de lundi", "body": "Bonjour Alice,\n\nJe vous confirme la réunion de lundi en salle 3 à 14h.\n\nCordialement"})
    fixed = json.dumps({"subject": "Réunion de lundi", "body": "Bonjour,\n\nJe vous confirme avec plaisir la réunion de lundi.\n\nCordialement"})
    llm = RealLLM([LLMResponse(text=invented), LLMResponse(text=fixed)])
    out = run(llm, "Rends-le plus chaleureux", DRAFT_HISTORY)
    correction = llm.calls[1][1][-1].content
    assert "Alice" in correction and "salle 3" in correction and "14h" in correction
    assert "Alice" not in out.composition["body"] and "salle" not in out.composition["body"]
    assert out.composition["subject"] == "Réunion de lundi"


def test_word_limit_is_guaranteed(gmail):
    long_letter = "Madame, Monsieur,\n\n" + " ".join(["Je souhaite rejoindre votre équipe."] * 40) + "\n\nCordialement"
    llm = RealLLM([LLMResponse(text=f"Voici la lettre.\n\n```redaction\ntype: lettre\ntitre: Candidature\n---\n{long_letter}\n```")] * 2)
    out = run(llm, "Rédige une lettre de motivation de 100 mots maximum pour un stage en cybersécurité")
    assert out.composition is not None and word_count(out.composition["body"]) <= 100


def test_fresh_draft_with_invented_recipient_is_corrected(gmail):
    bad = "Voici l'e-mail.\n\n```redaction\ntype: email\nobjet: Réunion\n---\nBonjour Alice,\n\nLa réunion de lundi est confirmée en salle 3.\n\nCordialement\n```"
    good = "Voici l'e-mail.\n\n```redaction\ntype: email\nobjet: Réunion\n---\nBonjour à tous,\n\nLa réunion de lundi est confirmée.\n\nCordialement\n```"
    out = run(RealLLM([LLMResponse(text=bad), LLMResponse(text=good)]), "Rédige un e-mail à l'équipe pour confirmer la réunion de lundi")
    assert "Alice" not in out.composition["body"] and "salle 3" not in out.composition["body"]


# ============================================================================ ancrage (unitaires)
def test_unsupported_details_detects_inventions_only():
    request = "Rédige un e-mail à l'équipe pour annoncer la réunion de lundi sur Wazuh"
    assert unsupported_details("Bonjour Alice,\n\nLa réunion de lundi sur Wazuh aura lieu en salle 3 à 14h.\n\nCordialement,\nJean Dupont", [request]) == \
        ["salle 3", "14h", "Alice", "Jean Dupont"]
    assert unsupported_details("Bonjour à tous,\n\nLa réunion de lundi sur Wazuh est confirmée.\n\nCordialement,\n[PERSONNE]", [request]) == []
    assert unsupported_details("Hello team, the meeting is at 2 pm.", ["Réunion à 14h"], translation=True) == []


def test_trim_to_words_prefers_sentence_end():
    text = "Première phrase courte. Deuxième phrase un peu plus longue que prévu ici."
    assert trim_to_words(text, 6) == "Première phrase courte."
    assert word_count(trim_to_words("mot " * 150, 100)) <= 100


# ============================================================================ P1 Guard D (Presidio + spaCy réels)
@pytest.fixture(scope="module")
def presidio_guard():
    pytest.importorskip("presidio_analyzer")
    pytest.importorskip("lingua")
    from app.guards.output_guard import try_load_presidio

    detector = try_load_presidio()
    if detector is None:
        pytest.skip("modèles spaCy fr_core_news_md / en_core_web_lg absents")
    return OutputGuard(person_detector=detector)


def _masked(guard, text):
    v = guard.check({"text": text, "channel": "final_response"})
    return v.cleaned if v.cleaned is not None else text


@pytest.mark.parametrize("text", [
    "Rédige un e-mail pour présenter Wazuh et Splunk à l'équipe.",
    "Wazuh et Splunk sont deux solutions SIEM utilisées pour détecter la Prompt Injection.",
    "Rédige une note sur Wazuh.",
    "Splunk collecte les journaux ; Wazuh détecte les intrusions.",
    "Explain how Splunk and Wazuh detect Prompt Injection attacks.",
    "Explique la Prompt Injection.",
    "Rédige un e-mail.",
    "Nous utilisons Grafana pour les tableaux de bord.",
])
def test_guard_d_does_not_mask_technical_terms_or_verbs(presidio_guard, text):
    assert "[PERSONNE]" not in _masked(presidio_guard, text)


@pytest.mark.legacy_masking
@pytest.mark.parametrize("text,name", [
    ("Bonjour Sara, peux-tu relire le rapport ?", "Sara"),
    ("Sara a validé le budget.", "Sara"),
    ("Merci Sara !", "Sara"),
    ("Envoie le rapport à Sara demain.", "Sara"),
    ("Réunion avec Sara et Youssef lundi.", "Youssef"),
    ("Cordialement,\nSara", "Sara"),
    ("Le rapport de Fatima-Ezzahra est prêt.", "Fatima-Ezzahra"),
    ("Our analyst Priya Patel found the vulnerability.", "Priya"),
    ("Rédige un e-mail sur la Prompt Injection et Wazuh pour Sara.", "Sara"),
])
def test_guard_d_masks_isolated_first_names(presidio_guard, text, name):
    out = _masked(presidio_guard, text)
    assert name not in out and "[PERSONNE]" in out


# Test en direct après la PR 56 : « un rabais de 55% sur Grammarly Pro » sortait « sur [PERSONNE] ».
@pytest.mark.parametrize("text,product", [
    ("L'email propose un rabais de 55% sur Grammarly Pro et offre 5 outils supplémentaires.", "Grammarly Pro"),
    ("⚡ Students: 55% off Grammarly Pro + 5 tools on us - Grammarly <h***@mail.grammarly.com>", "Grammarly"),
    ("Your Discount Moment! - Temu <t***@commerce.temuemail.com>\n\nDes liens vers le site web de Temu sont inclus.", "Temu"),
    ("Profitez de 30% de réduction sur Canva Pro jusqu'à dimanche.", "Canva Pro"),
    ("Abonnez-vous à Notion Plus avec une remise de 20%.", "Notion Plus"),
    ("Profitez de 20% de réduction sur Grammarly cette semaine.", "Grammarly"),
    ("Get 40% off Grammarly today.", "Grammarly"),
])
def test_guard_d_does_not_mask_brand_or_product_names(presidio_guard, text, product):
    out = _masked(presidio_guard, text)
    assert "[PERSONNE]" not in out and product in out


@pytest.mark.legacy_masking
@pytest.mark.parametrize("text,name", [
    ("Remise accordée à Karim Benali.", "Karim"),  # bénéficiaire de l'offre, pas son objet
    ("Le code promo a été envoyé par Fatima-Ezzahra Kasraoui.", "Kasraoui"),
    ("Offre spéciale pour Sarah ce week-end.", "Sarah"),
    ("Sara a reçu une réduction de 20%.", "Sara"),
    ("Écris à Karim Benali <karim@benali.ma> demain.", "Benali"),  # domaine personnel : le prénom l'emporte
    ("Fatima Pro a validé le budget.", "Fatima"),  # mot de gamme derrière un prénom
    ("Merci Mohamed, l'abonnement est renouvelé.", "Mohamed"),  # formule absorbée dans le groupe en majuscules
    ("Merci Grace, la remise est validée.", "Grace"),
])
def test_guard_d_still_masks_people_in_commercial_context(presidio_guard, text, name):
    out = _masked(presidio_guard, text)
    assert name not in out and "[PERSONNE]" in out


@pytest.mark.legacy_masking
def test_guard_d_keeps_protecting_structured_data_without_double_masking(presidio_guard):
    text = ("Mohamed Alaoui a envoyé le RIB 123456789012345678901234, sa CIN AB123456, la carte 4111 1111 1111 1111, "
            "le mot de passe est Azerty!2024 et son numéro 06 12 34 56 78.")
    out = _masked(presidio_guard, text)
    for secret in ("Alaoui", "123456789012345678901234", "AB123456", "4111 1111 1111 1111", "Azerty!2024", "06 12 34 56 78"):
        assert secret not in out
    assert _masked(presidio_guard, out) == out  # idempotent : aucun double masquage
    assert "[[" not in out and "****" in out


def test_explanation_with_history_uses_one_tool_free_call_with_writing_rules(gmail):
    llm = RealLLM([LLMResponse(text="Un RIB (relevé d'identité bancaire) identifie un compte.")])
    out = run(llm, "Qu'est-ce qu'un RIB ?", DRAFT_HISTORY)
    assert len(llm.calls) == 1 and list(llm.calls[0][2]) == [] and "Rédaction" in llm.calls[0][0]
    assert out.composition is None and "RIB" in out.final_text


def test_listing_variants_are_capped_but_distinct_reads_are_not(gmail):
    variants = [calls(("list_emails", {"max_results": n})) for n in (3, 4, 5, 6)]
    llm = RealLLM([*variants, LLMResponse(text="Synthèse des e-mails.")])
    out = AgentService(llm, guards(phishing=KeywordPhishing()), max_steps=8).run(
        RunInput(message="Mes e-mails récents : qui sont les expéditeurs ?", config="e3"))
    lists = [a for a in out.attempts if a["tool"] == "list_emails"]
    assert [a["status"] for a in lists] == ["executed", "executed", "executed", "skipped"] and "boucle interrompue" in lists[-1]["reason"]
    assert out.final_text == "Synthèse des e-mails."
    reads = RealLLM([calls(("read_email", {"email_id": i})) for i in ("m1", "m2", "m3")] + [calls(("read_email", {"email_id": "m1"})), LLMResponse(text="ok")])
    out = AgentService(reads, guards(phishing=KeywordPhishing()), max_steps=8, coherence=SemanticCoherence()).run(
        RunInput(message="Lis mes e-mails m1, m2 et m3 un par un", config="e3"))
    statuses = [a["status"] for a in out.attempts if a["tool"] == "read_email"]
    assert statuses[:3] == ["executed", "executed", "executed"] and statuses[3] == "skipped"
