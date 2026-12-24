import os, tempfile, secrets, time
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

tmp = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = os.environ.get(
    "TS_TEST_DB", "sqlite:///" + str(Path(tmp.name) / "test.db")
)
for name in ["L1", "L2", "ADMIN", "MANAGER"]:
    os.environ["TS_" + name + "_PASSWORD"] = secrets.token_hex(16)
from app.engine import normalize, detect, score, rules, parse, digest
from app.labs import scenario
from app.main import app
from app.store import db


@pytest.fixture(scope="module", autouse=True)
def release_test_database():
    """Dispose pooled connections before Windows removes the SQLite file."""
    try:
        yield
    finally:
        db.dispose()
        tmp.cleanup()


def fixtures(i):
    if i in [1, 2, 3, 4, 25]:
        return scenario(11)
    if i == 23:
        return scenario(10)
    return [
        dict(
            scenario(1)[0],
            action="login" if i == 19 else rules[i]["action"],
            unusual=True,
            external=True,
            count=200,
        )
    ]


@pytest.mark.parametrize("i", list(rules))
def test_match(i):
    es = fixtures(i)
    assert any(a["id"] == rules[i]["id"] for a in detect(es, {"192.0.2.10": 2e9}))


@pytest.mark.parametrize("i", list(rules))
def test_negative(i):
    es = [dict(e, approved=True) for e in fixtures(i)]
    assert not detect(es, {"192.0.2.10": 1})


@pytest.mark.parametrize("i", list(rules))
def test_disabled(i):
    assert all(
        a["id"] != rules[i]["id"] for a in detect(fixtures(i), {"192.0.2.10": 2e9}, [i])
    )


@pytest.mark.parametrize("i", range(1, 21))
def test_labs(i):
    ev = scenario(i)
    a = detect(ev)
    assert a and a == detect(ev[::-1])
    assert score(a) == score(a * 5)
    assert all(set(x["evidence"]) <= {e["event_id"] for e in ev} for x in a)


@pytest.mark.parametrize(
    "field,val",
    [
        ("timestamp", "2020-02-02"),
        ("timestamp", "invalid"),
        ("user", ""),
        ("event_id", "../"),
        ("confidence", 2),
        ("confidence", -1),
        ("count", 0),
        ("source_ip", "abc"),
        ("status", "bad"),
        ("source", "x"),
    ],
)
def test_invalid(field, val):
    with pytest.raises(ValueError):
        normalize(dict(scenario(1)[0], **{field: val}))


def test_source():
    assert normalize(
        dict(
            EventID=4625,
            EventRecordID=45,
            Computer="WS",
            TargetUserName="TEST",
            TimeCreated="2026-03-01T07:00:00+05:30",
        )
    )["timestamp"].endswith("01:30:00Z")
    assert (
        normalize(
            dict(
                agent=dict(name="WS"), rule={}, id="a", timestamp="2026-01-01T00:00:00Z"
            )
        )["source"]
        == "wazuh"
    )
    assert (
        normalize(
            dict(
                Operation="Send",
                Id="a",
                UserId="a",
                CreationTime="2026-01-01T00:00:00Z",
            )
        )["action"]
        == "send"
    )
    assert (
        normalize(
            dict(
                userPrincipalName="a",
                id="a",
                createdDateTime="2026-01-01T00:00:00Z",
                ipAddress="192.0.2.1",
                status=dict(errorCode=0),
            )
        )["status"]
        == "success"
    )


def test_window():
    ev = scenario(11)
    ev[-3]["timestamp"] = "2026-12-23T11:00:00Z"
    assert "TS-025" not in [a["id"] for a in detect(ev)]
    assert not detect(scenario(11)[1:5])


def test_formats():
    assert parse(b"a,b\nx,y", "csv") == [dict(a="x", b="y")]
    assert parse(b"{}\n{", "jsonl") == [{}, None]


@pytest.fixture(scope="module")
def client():
    with TestClient(
        app, base_url="http://testserver/api/v1/", headers={"x-traceshield": "1"}
    ) as c:
        yield c


def auth(c, name):
    c.headers["x-environment"] = "demo"
    r = c.post(
        "auth/login",
        json=dict(name=name, password=os.environ["TS_" + name.upper() + "_PASSWORD"]),
    )
    assert r.status_code == 200, r.text
    c.headers["x-csrf"] = r.json()["csrf"]


def test_session(client):
    c = client
    assert c.get("events").status_code == 401
    assert (
        c.post("auth/login", json=dict(name="admin", password="wrong")).status_code
        == 401
    )
    auth(c, "l1")
    assert c.post("auth/logout", headers={"x-csrf": "bad"}).status_code == 403
    assert c.get("users").status_code == 403
    assert c.post("auth/logout").status_code == 200
    assert c.get("auth/me").status_code == 401


def test_investigate(client):
    c = client
    auth(c, "l1")
    cases = c.get("incidents").json()
    assert len(cases) == 7 and cases[0]["score"] == 90
    path = "incidents/" + cases[0]["id"]
    assert c.patch(path).is_success
    assert c.post(path + "/notes", json={"note": "test"}).is_success
    assert c.post(path + "/escalate").is_success
    assert c.post(path + "/summarize").json()["evidence"]
    assert c.get(path + "/timeline").json()
    ev = c.get(path + "/evidence").json()[0]
    assert ev["verified"]
    assert c.get("raw/" + ev["id"]).status_code == 403
    key = c.post(path + "/response-requests").json()
    url = "response-requests/" + key + "/approve"
    assert c.post(url).status_code == 403
    auth(c, "l2")
    assert digest(c.get("raw/" + ev["id"]).content) == ev["sha256"]
    assert c.post(url).is_success
    assert c.post(url).status_code == 403
    assert c.post(path + "/close", json={"note": "simulation finished"}).is_success
    assert c.patch(path).status_code == 409
    auth(c, "admin")
    assert c.get(path).status_code == 403 and c.get("alerts").is_success
    assert c.get("audit").json()


@pytest.mark.parametrize("fmt", ["pdf", "csv", "md", "json"])
def test_reports(client, fmt):
    c = client
    auth(c, "l1")
    path = "incidents/" + c.get("incidents").json()[0]["id"]
    key = c.post(path + "/reports?fmt=" + fmt).json()
    out = c.get("reports/" + key + "/download")
    assert out.is_success and len(out.content) > 100
    if fmt == "pdf":
        assert out.content.startswith(b"%PDF")


def test_ingest(client):
    c = client
    auth(c, "l1")
    ev = scenario(11)
    assert c.post("events/ingest", json=ev).status_code == 400
    c.headers["x-environment"] = "imports"
    assert c.get("incidents").json() == []
    assert c.post("events/ingest", json=ev[::-1]).json()["accepted"] == len(ev)
    assert c.post("events/ingest", json=ev).json()["duplicates"] == len(ev)
    assert (
        c.post("events/import", files={"file": ("bad.jsonl", b"{\n{}")}).json()[
            "rejected"
        ]
        == 2
    )
    assert len(c.get("incidents").json()) == 1
    assert c.get("sources/health").json()["rejected"]


def test_replay(client):
    c = client
    auth(c, "l1")
    k = "replays/" + c.post("replays?i=1").json()
    assert c.post(k + "/pause").is_success
    assert c.get(k + "/results").status_code == 409
    assert c.post(k + "/resume").is_success
    assert c.post(k + "/step").is_success
    assert "result" not in c.get(k).json()
    auth(c, "l2")
    assert c.get(k).status_code == 404
    auth(c, "l1")
    a = dict(
        kind="identity",
        level="Medium",
        escalate=True,
        scope="one",
        gaps="unknown",
        next_step="confirm",
        report="EVT-00102 " + "verify " * 12,
        evidence=["EVT-00102"],
    )
    assert c.post(k + "/submit", json=a).json()["total"] == 100
    assert c.post(k + "/submit", json=a).status_code == 409
    assert c.get(k + "/results").json()["total"] == 100


def test_rules_and_users(client):
    c = client
    auth(c, "admin")
    assert c.post(
        "users", json=dict(name="new", role="l1", password=secrets.token_hex(16))
    ).is_success
    assert c.patch("users/new?active=false").is_success
    assert c.get("users").is_success
    assert c.post(
        "intel?ip=192.0.2.33&expires=" + str(int(time.time() + 1200))
    ).is_success
    auth(c, "manager")
    assert c.patch("rules/1?enabled=false").is_success
    assert c.get("coverage").json()[0]["enabled"] == False
    assert c.post("rules/1/test").json()
    a = c.get("alerts").json()[0]["key"]
    p = "alerts/" + a
    assert c.get(p + "/evidence").json()
    assert c.post(p + "/assign").is_success
    assert c.patch(p + "/status?state=Resolved").is_success


def test_attachment(client):
    c = client
    auth(c, "l1")
    p = (
        "incidents/"
        + next(i["id"] for i in c.get("incidents").json() if i["status"] == "Open")
        + "/attachments"
    )
    key = c.post(p, files={"file": ("untrusted.txt", b"example")}).json()["id"]
    assert c.get(p).json()[0]["verified"]
    assert c.get("attachments/" + key).content == b"example"
    c.headers["x-environment"] = "imports"
    assert c.get("attachments/" + key).status_code == 404


def test_metrics(client):
    c = client
    auth(c, "manager")
    assert "traceshield_alerts" in c.get("metrics").text


@pytest.mark.parametrize("ref", ["E0", "fabricated"])
def test_model(client, monkeypatch, ref):
    import httpx, json

    c = client
    auth(c, "l1")
    monkeypatch.setenv("OLLAMA_MODEL", "test")

    def fake(url, **kw):
        assert "example.org" not in kw["json"]["prompt"]
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "response": json.dumps(
                    dict(summary="summary", missing="missing", evidence=[ref])
                )
            },
        )

    monkeypatch.setattr(httpx, "post", fake)
    out = c.post(
        "incidents/" + c.get("incidents").json()[0]["id"] + "/summarize"
    ).json()
    assert out["mode"].startswith("Ollama") == (ref == "E0")
    assert "fabricated" not in out["evidence"]


def test_delivery(client, monkeypatch):
    import httpx
    from app.worker import deliver
    from app.store import db, rows, Session

    c = client
    auth(c, "l1")
    c.headers["x-environment"] = "imports"
    monkeypatch.setenv("SEARCH_URL", "http://invalid.example")
    assert c.post(
        "events/ingest", json=dict(scenario(1)[0], event_id="pending-1")
    ).is_success

    def fake(url, **kw):
        assert "pending-1" in kw["content"]
        return httpx.Response(
            200, request=httpx.Request("POST", url), json={"errors": False}
        )

    monkeypatch.setattr(httpx, "post", fake)
    deliver()
    assert c.get("events/statistics").json()["jobs"][-1]["state"] == "delivered"
    c.post("events/ingest", json=dict(scenario(1)[0], event_id="pending-2"))

    def fail(*a, **kw):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(httpx, "post", fail)
    for _ in range(5):
        deliver()
        with Session(db) as s, s.begin():
            for r in rows(s, "outbox", "imports"):
                r.data = dict(r.data, retry=0)
    assert any(
        r["state"] == "failed" for r in c.get("events/statistics").json()["jobs"]
    )


def test_websocket(client):
    c = client
    auth(c, "l1")
    with c.websocket_connect(
        "/api/v1/updates/demo", headers={"origin": "http://testserver"}
    ) as ws:
        assert ws.receive_json() == {"changed": False}


@pytest.mark.parametrize("i", [8, 13, 15, 31, 32, 36, 37, 39])
@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_thresholds(i, delta):
    event = dict(fixtures(i)[0], count=int(rules[i]["condition"].split()[2]) + delta)
    assert any(a["id"] == rules[i]["id"] for a in detect([event])) == (delta >= 0)


@pytest.mark.parametrize(
    "field,value",
    [("domain", "example.org"), ("sha256", "a" * 64), ("source_ip", "192.0.2.10")],
)
def test_indicator_expiry(client, field, value):
    auth(client, "admin")
    assert client.post(
        "intel", params={"ip": value, "expires": int(time.time()) + 1000}
    ).is_success
    e = normalize(dict(scenario(1)[0], **{field: value.upper()}))
    assert detect([e], {value: 2_000_000_000})[0]["id"] == "TS-019"
    assert not detect([e], {value: 1})


def test_cross_device():
    raw = dict(
        EventID=1,
        EventRecordID=12,
        User="alex",
        Computer="host1",
        TimeCreated="2026-12-22T09:10:00Z",
    )
    assert (
        normalize(raw)["event_id"] != normalize(dict(raw, Computer="host2"))["event_id"]
    )


def test_pending_resolution(client):
    c = client
    auth(c, "l1")
    c.headers["x-environment"] = "imports"
    assert c.post(
        "events/ingest", json=scenario(16, "endpoint@example.org", 34)
    ).is_success
    case = next(
        x for x in c.get("incidents").json() if x["user"] == "endpoint@example.org"
    )
    path = "incidents/" + case["id"]
    key = c.post(path + "/response-requests").json()
    assert c.post(path + "/response-requests").status_code == 409
    assert c.post(path + "/close", json={"note": "   "}).status_code == 422
    assert c.post(
        path + "/close", json={"note": "Approved maintenance confirmed"}
    ).is_success
    assert all(a["status"] == "Resolved" for a in c.get(path).json()["alerts"])
    assert any(
        x["id"] == key and x["state"] == "Cancelled" for x in c.get("responses").json()
    )


def test_replay_boundaries(client):
    auth(client, "l1")
    assert len(client.get("scenarios").json()) == 20
    assert client.post("replays?i=21").status_code == 422
    path = "replays/" + client.post("replays?i=20").json()
    assert client.get(path + "/results").status_code == 409
    auth(client, "l2")
    assert client.get(path).status_code == 404


def test_wazuh_tail(client, tmp_path):
    from app.collector import transfer
    import json

    auth(client, "l1")
    path = tmp_path / "stream.jsonl"
    checkpoint = tmp_path / "state.json"
    row = dict(
        agent={"name": "WS-91"},
        rule={"level": 12},
        timestamp="2026-12-22T12:00:00Z",
        id="WZ-91",
        data={"win": {"system": {"eventID": "1"}, "eventdata": {"user": "charlie"}}},
    )
    path.write_bytes(json.dumps(row).encode() + b"\n{")
    import httpx

    with pytest.raises(httpx.HTTPStatusError):
        transfer(path, checkpoint, client)
    assert not checkpoint.exists()
    client.headers["x-environment"] = "imports"
    assert transfer(path, checkpoint, client)["accepted"] == 1
    assert any(
        a["id"] == "TS-033" and a["user"] == "charlie"
        for a in client.get("alerts").json()
    )
    assert transfer(path, checkpoint, client) is None
    with path.open("ab") as f:
        f.write(b"}\n")
    assert transfer(path, checkpoint, client)["rejected"] == 1
    path.write_bytes(json.dumps(row).encode() + b"\n")
    assert transfer(path, checkpoint, client)["duplicates"] == 1


def test_long_pdf():
    from io import BytesIO
    from pypdf import PdfReader
    from app.reporting import export

    case = dict(
        id="INC-BOUNDARY",
        title="Review",
        environment="demo",
        user="Alex",
        score=10,
        level="Low",
        status="Open",
        owner="l1",
        alerts=[],
        history=[],
    )
    pdf = PdfReader(
        BytesIO(
            export(
                case,
                [dict(scenario(1)[0], event_id=f"EV-{i}") for i in range(100)],
                "pdf",
            )
        )
    )
    assert len(pdf.pages) >= 3 and "EV-99" in pdf.pages[-1].extract_text()
