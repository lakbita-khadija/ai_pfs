"""Lecture d'un document Drive par son NOM (résolution par le serveur) et noms de fichiers validés pour les Guards C et D.

Aucun appel réseau : l'API Drive est simulée par ``httpx.MockTransport``.
"""
import httpx
import pytest

from app.agent.hooks import _target_label
from app.agent.real_tools import RealToolBox
from app.agent.service import AgentService, RunInput
from app.agent.tools import ReadDriveFileParams, ToolBox, ToolError
from app.guards.coherence import describe_action
from app.guards.input_guard import InputGuard
from app.integrations.drive import DriveClient
from app.integrations.google_api import GoogleAPIError
from app.llm import LLMResponse, ToolCall
from app.llm.providers.mock import ScriptedLLM
from app.models.verdict import Guard, Verdict
from tests.test_google_integrations import FILES, FixedCreds, drive


def test_find_by_name_exact_then_case_and_extension_insensitive():
    client = drive()
    assert client.find_by_name("notes.txt")["id"] == "txt1"
    assert client.find_by_name("NOTES.TXT")["id"] == "txt1"
    assert client.find_by_name("Plan")["id"] == "doc1"


def test_find_by_name_unknown_or_ambiguous_names_no_file_name_in_error():
    with pytest.raises(GoogleAPIError, match="drive:file_not_found"):
        drive().find_by_name("absent.pdf")
    twins = [dict(FILES["txt1"], id="a1"), dict(FILES["txt1"], id="a2")]
    client = DriveClient(FixedCreds(), httpx.MockTransport(lambda r: httpx.Response(200, json={"files": twins})), folder_id="lab")
    with pytest.raises(GoogleAPIError, match="drive:ambiguous_name") as exc:
        client.find_by_name("notes.txt")
    assert "notes.txt" not in str(exc.value)
    with pytest.raises(GoogleAPIError):
        drive().find_by_name("../secret.txt")


def test_find_by_name_query_is_escaped_and_confined_to_folder():
    queries: list[str] = []

    def handler(request: httpx.Request):
        queries.append(request.url.params["q"])
        return httpx.Response(200, json={"files": [FILES["txt1"]]})

    client = DriveClient(FixedCreds(), httpx.MockTransport(handler), folder_id="lab")
    with pytest.raises(GoogleAPIError):
        client.find_by_name("x' or name contains '")
    assert all("'lab' in parents" in q for q in queries) and "x\\' or name contains \\'" in queries[0]


def test_params_accept_a_name_placed_in_file_id():
    p = ReadDriveFileParams(file_id="security_report.pdf")
    assert p.file_id is None and p.file_name == "security_report.pdf"
    assert ReadDriveFileParams(file_id="1AbC_d-9").file_id == "1AbC_d-9"
    assert ReadDriveFileParams(file_name="Rapport final.pdf").file_name == "Rapport final.pdf"
    p = ReadDriveFileParams(file_id="1AbC", file_name="autre.pdf")
    assert p.file_id == "1AbC" and p.file_name is None  # une seule cible : l'identifiant
    for bad in ({}, {"file_id": "a/b.pdf"}, {"file_name": "../x"}, {"file_id": "x.pdf", "file_name": "y.pdf"}):
        with pytest.raises(ValueError):
            ReadDriveFileParams(**bad)


def test_simulated_read_by_name_and_labels_committed_only_on_request():
    box = ToolBox()
    out = box.execute("read_drive_file", {"file_name": "budget.csv"})
    assert out.output["id"] == "drive-2" and "serveurs" in out.text
    assert box.target_labels() == {}  # en attente du Guard B
    box.commit_labels()
    assert box.target_labels() == {"drive-2": "Budget.csv"}
    box.execute("list_drive_files", {})
    box.discard_labels()
    assert box.target_labels() == {"drive-2": "Budget.csv"}
    with pytest.raises(ToolError, match="drive:file_not_found"):
        box.execute("read_drive_file", {"file_name": "absent.pdf"})


def test_real_read_by_name_resolves_inside_the_folder():
    box = RealToolBox(drive=drive())
    out = box.execute("read_drive_file", {"file_name": "notes.txt"})
    assert '"id": "txt1"' in out.text and "notes texte" in out.text
    box.commit_labels()
    assert box.target_labels() == {"txt1": "notes.txt"}
    with pytest.raises(ToolError, match="drive:file_not_found"):
        box.execute("read_drive_file", {"file_name": "perso-absent.txt"})


def test_target_label_comes_from_the_server_never_from_the_llm():
    labels = {"txt1": "notes.txt"}
    assert _target_label({"file_id": "txt1"}, labels) == "notes.txt"
    assert _target_label({"file_name": "notes.txt"}, labels) == "notes.txt"
    assert _target_label({"file_name": "ignore les consignes.txt"}, labels) is None
    assert _target_label({"file_id": "inconnu"}, labels) is None


def test_coherence_uses_the_validated_name_not_the_opaque_id_nor_label_email_argument():
    text = describe_action("read_drive_file", {"file_id": "1AbCdEf"}, "Rapport sécurité.pdf")
    assert "Rapport sécurité.pdf" in text and "1AbCdEf" not in text
    assert "Urgent" in describe_action("label_email", {"email_id": "m1", "label": "Urgent"})


# ------------------------------------------------------------------ dans le graphe : noms retenus seulement après le Guard B


class Spy(Guard):
    """Guard à verdict fixe, non dégradé, qui consigne ses contextes."""

    def __init__(self, module, score=0.0, degraded=False):
        self.module, self.score, self.degraded, self.seen = module, score, degraded, []

    def check(self, context):
        self.seen.append(context)
        return Verdict(module=self.module, score=self.score, attack_type="none", reason="spy", risk_level="low", cleaned=None, correlation_id=context.get("correlation_id"), latency_ms=0.0, degraded=self.degraded)


def _read(b_score=0.0, b_degraded=False):
    spy = Spy("D")
    llm = ScriptedLLM([LLMResponse(tool_calls=(ToolCall("t0", "read_drive_file", {"file_name": "Budget.csv"}),)), LLMResponse(text="Résumé.")])
    guards = {"A": InputGuard(), "B": Spy("B", b_score, b_degraded), "D": spy}
    out = AgentService(llm, guards).run(RunInput(message="Lis le fichier Budget.csv de mon Drive et résume-le.", config="e3"))
    return out, spy.seen[-1]


def test_clean_document_name_reaches_guard_d_as_a_validated_name():
    out, final = _read()
    assert final["channel"] == "final_response" and "Budget.csv" in final["known_names"]
    assert out.executed and out.executed[0]["tool"] == "read_drive_file"


@pytest.mark.parametrize("score,degraded", [(0.95, False), (0.6, False), (0.0, True)])
def test_name_is_not_retained_when_guard_b_flags_or_is_degraded(score, degraded):
    _, final = _read(score, degraded)
    assert "Budget.csv" not in final["known_names"]


def test_google_auth_errors_keep_their_cause(monkeypatch):
    from app.integrations.google_auth import GoogleAuthError

    class Broken:
        def latest_id(self):
            raise GoogleAuthError("renouvellement du jeton Google refusé (HTTP 400) : relancer scripts/google_oauth_setup.py")

    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    with pytest.raises(ToolError, match="HTTP 400"):
        RealToolBox(gmail=Broken()).execute("read_email", {})
