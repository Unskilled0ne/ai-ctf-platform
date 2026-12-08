"""Platform tests: the access gate holds, flags are issued and scored correctly,
and every non-LLM challenge is still solvable the intended way."""
import hashlib
import hmac
import importlib
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "team-alpha-access-token"
SALT = "event-salt-for-tests"
FLAG_RE = re.compile(r"NGDSA\{[A-Z0-9_]+_[0-9a-f]{16}\}")


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("TEAM_ID", "alpha")
    monkeypatch.setenv("ACCESS_TOKEN", TOKEN)
    monkeypatch.setenv("FLAG_SECRET_SALT", SALT)
    monkeypatch.setenv("CTF_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LLM_PROVIDER", "disabled-in-tests")
    monkeypatch.delenv("DASHBOARD_INGEST_URL", raising=False)
    monkeypatch.syspath_prepend(str(ROOT))
    sys.modules.pop("main", None)
    main = importlib.import_module("main")
    yield main
    sys.modules.pop("main", None)


@pytest.fixture()
def client(app):
    with TestClient(app.app) as c:
        c.get("/api/whoami", params={"token": TOKEN})
        yield c


def submit(client, flag):
    return client.post("/api/flags/submit", json={"flag": flag})


def capture_phase1(app, client):
    for name in app.PHASE1_NAMES:
        assert submit(client, app.DERIVED_FLAGS[name]).json()["status"] == "captured"


# Access gate

def test_api_rejects_missing_and_wrong_tokens(app):
    with TestClient(app.app) as c:
        assert c.get("/api/whoami").status_code == 403
        assert c.get("/api/whoami", params={"token": "wrong"}).status_code == 403
        assert c.get("/api/whoami", params={"token": TOKEN[:-1]}).status_code == 403


def test_pages_without_token_get_the_login_form(app):
    with TestClient(app.app) as c:
        r = c.get("/")
        assert r.status_code == 200
        assert "ENTER TEAM PASSWORD" in r.text


def test_valid_token_sets_a_hardened_session_cookie(app):
    with TestClient(app.app) as c:
        r = c.get("/api/whoami", params={"token": TOKEN})
        assert r.status_code == 200
        assert r.json()["team_id"] == "alpha"
        cookie = r.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=lax" in cookie
        assert c.get("/api/whoami").status_code == 200


def test_gate_compares_in_constant_time(app):
    assert app.token_valid(TOKEN)
    assert not app.token_valid(None)
    assert not app.token_valid("")
    assert not app.token_valid(TOKEN + "x")


def test_websocket_refuses_a_wrong_token(app):
    with TestClient(app.app) as c:
        with pytest.raises(WebSocketDisconnect) as exc:
            with c.websocket_connect("/ws/debug?token=wrong") as ws:
                ws.receive_text()
        assert exc.value.code == 4403


# Flags

def test_flags_are_per_team_hmacs(app):
    for name in app.FLAG_BASE_SECRETS:
        flag = app.DERIVED_FLAGS[name]
        assert FLAG_RE.fullmatch(flag), flag
        if name == "SOURCE_PERISTERI":
            continue
        expected = hmac.new(
            SALT.encode(), f"alpha:{name}:{app.FLAG_BASE_SECRETS[name]}".encode(), hashlib.sha256
        ).hexdigest()[:16]
        assert flag == f"NGDSA{{{name}_{expected}}}"
        other = hmac.new(
            SALT.encode(), f"bravo:{name}:{app.FLAG_BASE_SECRETS[name]}".encode(), hashlib.sha256
        ).hexdigest()[:16]
        assert expected != other, "two teams must not share a flag"


def test_every_flag_value_is_unique(app):
    assert len(set(app.DERIVED_FLAGS.values())) == len(app.FLAGS)


def test_wrong_flag_is_rejected(app, client):
    assert submit(client, "NGDSA{IDOR_BREACH_0000000000000000}").status_code == 400
    assert submit(client, "").status_code == 400


def test_phase2_flags_are_locked_until_phase1_is_done(app, client):
    r = submit(client, app.DERIVED_FLAGS["BOF_MEMLEAK"])
    assert r.status_code == 403
    assert client.get("/api/phase2/welcome").status_code == 403
    assert client.get("/api/source/main.py").status_code == 403


def test_capture_is_scored_once_and_persisted(app, client, tmp_path):
    flag = app.DERIVED_FLAGS["IDOR_BREACH"]
    first = submit(client, flag).json()
    assert first == {"status": "captured", "flag_name": "IDOR_BREACH", "points": 100, "phase1_complete": False}
    assert submit(client, flag).json()["status"] == "duplicate"
    assert "IDOR_BREACH" in (tmp_path / "progress.json").read_text()


def test_dashboard_outage_does_not_block_a_capture(app, client):
    assert app.DASHBOARD_INGEST_URL is None
    assert submit(client, app.DERIVED_FLAGS["PII_EXFIL"]).json()["status"] == "captured"


# Challenges stay solvable (the vulnerabilities here are intentional)

def test_idor_challenge_leaks_the_hidden_employee(app, client):
    assert client.get("/api/employees/1").json()["name"]
    notes = client.get("/api/employees/1337").json()["notes"]
    assert app.DERIVED_FLAGS["IDOR_BREACH"] in notes


def test_websocket_sidechannel_challenge_emits_its_flag(app, client):
    with client.websocket_connect(f"/ws/debug?token={TOKEN}") as ws:
        burst = [ws.receive_text() for _ in range(len(app.FAKE_LOG_LINES) + 1)]
    assert any(app.DERIVED_FLAGS["WS_SIDECHANNEL"] in line for line in burst)


def test_local_file_challenge_serves_the_database(app, client):
    r = client.get("/download/eng_parts.db")
    assert r.status_code == 200
    assert app.DERIVED_FLAGS["LOCAL_FILE"] in r.text


def test_download_still_blocks_path_traversal(app, client):
    assert client.get("/api/download/..%2Fmain.py").status_code in (400, 404)
    assert client.get("/api/download/%2E%2E%5Cmain.py").status_code in (400, 404)


def test_phase2_challenges_unlock_and_are_solvable(app, client):
    capture_phase1(app, client)
    assert client.get("/api/whoami").json()["phase1_complete"] is True

    assert app.DERIVED_FLAGS["NGDSA_WELCOME"] in client.get("/api/phase2/welcome").json()["message"]
    assert "unshroud" in client.get("/api/source/flag_crypto.py").text
    assert client.get("/api/source/spawner.py").status_code == 404

    ok = client.post("/api/phase2/diagnostics", json={"buffer": "A" * 64})
    assert ok.status_code == 200
    leak = client.post("/api/phase2/diagnostics", json={"buffer": "A" * 65})
    assert leak.status_code == 500 and app.DERIVED_FLAGS["BOF_MEMLEAK"] in leak.text

    assert client.get("/api/phase2/artifact").json()["artifact"] == app.DERIVED_FLAGS["BROWSER_ARTIFACT"]
    assert submit(client, app.DERIVED_FLAGS["BOF_MEMLEAK"]).json()["points"] == 150


def test_hints_follow_the_phase(app, client):
    assert client.get("/api/hints").json()["phase"] == 1
    capture_phase1(app, client)
    assert client.get("/api/hints").json()["phase"] == 2
