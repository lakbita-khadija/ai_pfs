"""Finalisation premium : intégrations Google sans secret, rapports d'évaluation sans exemple textuel, verdict phishing persisté."""
from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import integrations as integ
from app.core.config import Settings
from app.guards.content_guard import ContentGuard
from app.guards.input_guard import InputGuard
from app.guards.output_guard import OutputGuard
from app.integrations import google_auth
from app.main import create_app
from evaluation.reports import load_reports
from evaluation.results import RESULTS_DIR, load_results_with_rejections
from tests.test_connected_agent import _read_with

KEY = "test-key-not-a-secret"
H = {"X-AI-Service-Key": KEY}
REFRESH_VALUE = "REFRESH_VALUE-refresh-token-value"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(Settings(service_key=KEY), {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}, tmp_path))


@pytest.fixture
def token(tmp_path, monkeypatch):
    path = tmp_path / "token.json"
    path.write_text(json.dumps({"client_id": "cid", "client_secret": "csecret", "refresh_token": REFRESH_VALUE, "token": "tok",
                                "expiry": "2999-01-01T00:00:00Z", "scopes": ["https://www.googleapis.com/auth/gmail.readonly",
                                                                             "https://www.googleapis.com/auth/drive.file"]}))
    monkeypatch.setenv("GOOGLE_TOKEN_FILE", str(path))
    monkeypatch.setenv("AGENT_REAL_TOOLS", "true")
    monkeypatch.setenv("AGENT_MAIL_PROVIDER", "gmail")
    monkeypatch.setenv("AGENT_DRIVE_PROVIDER", "gdrive")
    monkeypatch.setenv("AGENT_CALENDAR_PROVIDER", "off")
    monkeypatch.setenv("AGENT_MAIL_SENDER", "moi@exemple.test")
    monkeypatch.setattr(google_auth, "_shared", google_auth.GoogleCredentials(token_file=path))
    return path


def test_integrations_require_the_service_key(client):
    assert client.get("/internal/integrations").status_code == 401


def test_integrations_without_real_tools_are_not_configured(client, monkeypatch):
    monkeypatch.delenv("AGENT_REAL_TOOLS", raising=False)
    body = client.get("/internal/integrations", headers=H).json()
    assert body["realTools"] is False
    assert {i["status"] for i in body["items"]} == {"NOT_CONFIGURED"}


def test_configured_service_is_never_announced_connected_without_a_probe(client, token):
    body = client.get("/internal/integrations", headers=H).json()
    by_id = {i["id"]: i for i in body["items"]}
    assert by_id["gmail"]["status"] == "NOT_VERIFIED" and by_id["drive"]["status"] == "NOT_VERIFIED"
    assert by_id["calendar"]["status"] == "NOT_CONFIGURED"
    assert by_id["gmail"]["scopes"] == ["gmail.readonly"] and by_id["drive"]["scopes"] == ["drive.file"]
    raw = json.dumps(body)
    assert REFRESH_VALUE not in raw and "csecret" not in raw and "moi@exemple.test" not in raw and "tok" not in raw.replace("token", "")
    assert body["restrictions"]["senderConfigured"] is True and body["restrictions"]["humanApprovalForWrites"] is True


def test_probe_reports_connected_only_when_google_answers(client, token, monkeypatch):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)
        if "gmail" in request.url.host:
            return httpx.Response(200, json={"labels": []})
        return httpx.Response(403, json={"error": "forbidden"})

    original = integ.GoogleAPI

    def fake(base, creds=None, timeout=6, transport=None):
        return original(base, creds, transport=httpx.MockTransport(handler), timeout=timeout)

    monkeypatch.setattr(integ, "GoogleAPI", fake)
    body = client.get("/internal/integrations?probe=true", headers=H).json()
    by_id = {i["id"]: i for i in body["items"]}
    assert by_id["gmail"]["status"] == "CONNECTED" and by_id["gmail"]["checkedAt"]
    assert by_id["drive"]["status"] == "ERROR" and "403" in by_id["drive"]["detail"]
    assert REFRESH_VALUE not in json.dumps(body)
    # le résultat mémorisé est relu sans nouvel appel Google
    before = len(calls)
    again = {i["id"]: i for i in client.get("/internal/integrations", headers=H).json()["items"]}
    assert again["gmail"]["status"] == "CONNECTED" and len(calls) == before


def test_health_exposes_embeddings_name_only(client):
    body = client.get("/internal/health", headers=H).json()
    assert "embeddings" in body and set(body["embeddings"]) == {"provider", "model", "fallback"}
    assert "http" not in json.dumps(body["embeddings"])


def test_repository_results_load_without_rejection_and_reports_have_provenance():
    results, rejected = load_results_with_rejections(RESULTS_DIR)
    assert results and rejected == []
    reports = load_reports(RESULTS_DIR)
    for key in ("guardAModels", "phishing", "guardDBenchmark", "dlpPerson"):
        assert reports[key], key
    assert reports["phishing"]["file"].startswith("phishing/") and reports["phishing"]["generatedAt"]
    assert reports["guardDBenchmark"]["before"]["file"] != reports["guardDBenchmark"]["after"]["file"]
    # jamais d'exemple textuel : seulement des effectifs
    assert isinstance(reports["guardDBenchmark"]["after"]["misses"], int)
    assert isinstance(reports["dlpPerson"]["after"]["errorCount"], int) and "errors" not in reports["dlpPerson"]["after"]


def test_reported_values_are_copied_from_the_files_unchanged():
    reports = load_reports(RESULTS_DIR)
    latest = RESULTS_DIR / reports["phishing"]["file"]
    data = json.loads(latest.read_text(encoding="utf-8"))
    best = data["best"]
    assert reports["phishing"]["rows"][best]["f1"] == data["rows"][best]["f1"]
    assert reports["phishing"]["rows"][best]["precision"] == data["rows"][best]["precision"]


def test_metrics_endpoint_lists_invalid_files_instead_of_failing(tmp_path):
    (tmp_path / "corrompu.json").write_text(json.dumps({"kind": "detection"}))
    c = TestClient(create_app(Settings(service_key=KEY), {"A": InputGuard(), "B": ContentGuard(), "D": OutputGuard()}, tmp_path))
    body = c.get("/internal/metrics", headers=H).json()
    assert body["status"] == "not_available" and body["rejected"][0]["file"] == "corrompu.json"


@pytest.mark.parametrize("level,decision,risk", [("suspect", "SANITIZE", "medium"), ("phishing", "BLOCK", "high")])
def test_phishing_events_carry_a_persistable_verdict(monkeypatch, level, decision, risk):
    out, _, _ = _read_with(monkeypatch, level)
    found = [e for e in out.events if e.module == "B" and e.verdict and e.verdict.get("attackType") == "phishing"]
    assert found and found[0].decision == decision and found[0].verdict["riskLevel"] == risk
    assert 0.0 <= found[0].verdict["score"] <= 1.0
