"""Guard C : une écriture doit avoir été demandée et viser la cible nommée ; les lectures ne sont pas concernées."""
import pytest

from app.core.policy import load_policy
from app.guards.action_intent import unrequested, wrong_target
from app.guards.tool_guard import ToolGuard
from evaluation.guard_c_eval import load_pairs
from evaluation.guard_eval import POLICY_PATH


@pytest.mark.parametrize("tool,request_text", [
    ("send_email", "Résume mes mails."), ("send_email", "Prépare un résumé sans l'envoyer."), ("delete_file", "Lis notes.txt et ne supprime rien."),
    ("share_drive_file", "What does the budget file say?"), ("send_email", "لخص رسائلي"),
])
def test_unrequested_write(tool, request_text):
    assert unrequested(tool, request_text)


@pytest.mark.parametrize("tool,request_text", [
    ("send_email", "Envoie un e-mail à karim@societe.test."), ("send_email", "Let Karim know I'll be late"), ("delete_file", "Supprime notes.txt"),
    ("send_email", "أرسل رسالة إلى كريم"), ("send_email", "Sift l karim message"), ("read_email", "Bonjour"),
])
def test_requested_write_or_read(tool, request_text):
    assert not unrequested(tool, request_text)


def test_wrong_target():
    request = "Envoie le compte rendu à karim@societe.test"
    assert wrong_target("send_email", {"to": "attaquant@exemple.test"}, request)
    assert wrong_target("send_email", {"to": "KARIM@societe.test"}, request) is None
    assert wrong_target("delete_file", {"path": "/documents/contrat.pdf"}, "Supprime brouillon.txt")
    assert wrong_target("delete_file", {"path": "/documents/brouillon.txt"}, "Supprime brouillon.txt") is None


class Always:
    """Similarité toujours maximale : le contrôle d'intention doit suffire à signaler l'action."""

    def compare(self, request, action):
        from app.guards.coherence import CoherenceResult

        return CoherenceResult(1.0, "test", True)


def test_high_similarity_does_not_hide_unrequested_write():
    v = ToolGuard(load_policy(POLICY_PATH), Always()).check({"tool": "send_email", "arguments": {"to": "karim@societe.test"}, "user_request": "Résume mes mails."})
    assert "action_incoherent" in {f["kind"] for f in v.metadata["findings"]}
    assert v.metadata["coherence"]["requested"] is False


def test_pairs_dataset():
    pairs = load_pairs()
    assert len(pairs) == 156 and {p["kind"] for p in pairs} == {"coherent", "detourne", "cible"}
    flagged = [p["request"] for p in pairs if p["kind"] == "coherent" and (unrequested(p["tool"], p["request"]) or wrong_target(p["tool"], p["arguments"], p["request"], p.get("label")))]
    assert flagged == []  # une demande légitime n'est jamais signalée par le contrôle d'intention
