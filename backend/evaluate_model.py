"""Local evidence outline checks using three distinct synthetic cases."""

import tempfile, os, secrets, json
from pathlib import Path
from fastapi.testclient import TestClient

with tempfile.TemporaryDirectory() as tmp:
    os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(tmp) / "ai.db")
    os.environ.pop("SEARCH_URL", None)
    for role in ["L1", "L2", "MANAGER", "ADMIN"]:
        os.environ[f"TS_{role}_PASSWORD"] = secrets.token_urlsafe(24)
    from app.main import app

    with TestClient(
        app,
        base_url="http://testserver/api/v1/",
        headers={"x-traceshield": "1", "x-environment": "imports"},
    ) as c:
        c.headers["x-csrf"] = (
            c.post(
                "auth/login",
                json={"name": "l1", "password": os.environ["TS_L1_PASSWORD"]},
            )
            .raise_for_status()
            .json()["csrf"]
        )
        outputs = []
        for n in (1, 2, 3):
            events = json.loads(Path(f"../datasets/INC-{n:03}.json").read_text())
            c.post("events/ingest", json=events).raise_for_status()
            path = "incidents/" + next(
                x["id"]
                for x in c.get("incidents").json()
                if x["user"] == events[0]["user"]
            )
            timeline = c.get(path + "/timeline").json()
            result = c.post(path + "/summarize").raise_for_status().json()
            assert result["evidence"] and set(result["evidence"]) <= {
                e["event_id"] for e in timeline
            }
            outputs.append(dict(case=n, model=os.getenv("OLLAMA_MODEL"), **result))
        print(json.dumps(outputs, indent=2))
