"""Reproduce ten lab investigations through FastAPI and verify 40 exports."""

import csv, json, os, secrets, sys, tempfile
from pathlib import Path
from io import BytesIO, StringIO
from fastapi.testclient import TestClient
from pypdf import PdfReader

root = Path(__file__).resolve().parent.parent
cases = [
    (
        11,
        "Business email compromise",
        "Five failures precede a successful anomalous sign-in, mailbox changes, 125 sends and 70 downloads. The sequence supports possible takeover. Payment diversion remains unproven.",
        "A password reset and authorized bulk mailing could explain part of the sequence. Check change records and the forwarding recipient separately.",
        "Escalate immediately to L2 and finance. Verify payment changes by an independent call. Preserve message trace and forwarding history before requesting simulated restriction.",
    ),
    (
        1,
        "Suspicious authentication",
        "A new device and unusual location coincide on a successful sign-in. No mailbox activity is present.",
        "VPN egress or device replacement could trigger both flags. Obtain MFA outcome and device registration.",
        "Contact the account owner independently. Escalate if the user denies access or the device is unmanaged.",
    ),
    (
        16,
        "Suspicious endpoint activity",
        "An anomalous process and protected file change precede a monitoring disable event and a reported 22-minute gap. The supplied records lack a binary hash or process ancestry.",
        "An approved endpoint upgrade could account for all four observations. Verify maintenance timing and signed package inventory.",
        "Send to L2 despite the numerical score. Preserve endpoint logs and request simulated isolation review if the change lacks authorization. Verify telemetry recovery independently.",
    ),
    (
        2,
        "Phishing investigation",
        "A phishing label and unusual inbox rule appear one minute apart. No click or message identifier ties them together.",
        "A training message and a legitimate mail filter could coincide. Check training schedules and header authentication.",
        "Preserve original headers, ask the owner about the filter and refer confirmed interaction to L2.",
    ),
    (
        5,
        "External mailbox forwarding",
        "A forwarding action has the external flag. Destination and affected messages are absent.",
        "A migration or contracted mailbox could be approved. Verify the destination against the exception register.",
        "Refer to the messaging team for recipient validation. If unauthorized, request simulated suspension and assess delivery scope.",
    ),
    (
        8,
        "Unexpected privilege change",
        "The grant is followed by unusual administration on the same identity. The granted role and actor are unknown.",
        "Compare with just-in-time elevation tickets and the planned change window.",
        "Escalate unapproved grants to identity operations. Obtain actor, permission delta and expiry before recommending rollback.",
    ),
    (
        12,
        "Potential data exposure",
        "Unusual document access, 70 downloads and an external share are linked. Recipient access has not been demonstrated.",
        "An approved partner transfer could explain the sequence. Request data classification and sharing permissions.",
        "Escalate to the data owner and L2. Preserve share history and verify actual recipient access before assessing loss.",
    ),
    (
        6,
        "Cloud application consent",
        "An unusual consent event warrants review. No token use or specific permission set is visible.",
        "A sanctioned productivity application may be new to the tenant. Check publisher and app inventory.",
        "Obtain permission scopes and consent actor. Escalate unexpected grants to the identity team for simulated review.",
    ),
    (
        9,
        "Monitoring interruption",
        "The agent reports a 22-minute gap. There is no recorded process or disable event in this sample.",
        "Sleep, maintenance or a collector outage could interrupt telemetry. Compare adjacent hosts and power state.",
        "Open a monitoring ticket. Escalate if coverage cannot be restored or independent tampering evidence appears.",
    ),
    (
        3,
        "Travel false positive",
        "The sign-in triggered location and device rules. A subsequent synthetic travel confirmation is contextual evidence outside the alert timeline.",
        "Travel explains geography. Device ownership still needs independent verification in a real investigation.",
        "Record a benign lab disposition based on the supplied confirmation. In practice verify the device and MFA first. Avoid a permanent geography exception.",
    ),
]


def verify(write=False):
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["DATABASE_URL"] = "sqlite:///" + str(Path(tmp) / "cases.db")
        for key in ["SEARCH_URL", "OLLAMA_MODEL"]:
            os.environ.pop(key, None)
        for role in ["L1", "L2", "MANAGER", "ADMIN"]:
            os.environ["TS_" + role + "_PASSWORD"] = secrets.token_urlsafe(24)
        from app.main import app
        from app.engine import digest
        from app.labs import scenario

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
            for n, (lab, title, analysis, alternative, decision) in enumerate(cases, 1):
                ref = f"INC-{n:03}"
                events = scenario(lab, f"case{n:02}@example.org", n + 40)
                raw = json.dumps(events, indent=2).encode()
                file = root / "datasets" / (ref + ".json")
                if write:
                    file.write_bytes(raw)
                assert file.read_bytes() == raw
                response = (
                    c.post(
                        "events/ingest",
                        content=raw,
                        headers={"content-type": "application/json"},
                    )
                    .raise_for_status()
                    .json()
                )
                assert response["accepted"] == len(events)
                found = [
                    v
                    for v in c.get("incidents").json()
                    if v["user"] == events[0]["user"]
                ]
                assert len(found) == 1
                path = "incidents/" + found[0]["id"]
                case = c.get(path).json()
                assert c.get(path + "/evidence").json()[0]["sha256"] == digest(raw)
                timeline = c.get(path + "/timeline").json()
                ids = [e["event_id"] for e in timeline]
                assert ids and set(ids) == {
                    v for a in case["alerts"] for v in a["evidence"]
                }
                c.post(path + "/notes", json={"note": decision}).raise_for_status()
                for fmt in ["pdf", "csv", "md", "json"]:
                    key = c.post(path + "/reports?fmt=" + fmt).raise_for_status().json()
                    data = (
                        c.get("reports/" + key + "/download").raise_for_status().content
                    )
                    if fmt == "json":
                        assert json.loads(data)["events"] == timeline
                    elif fmt == "csv":
                        assert [
                            r["event_id"]
                            for r in csv.DictReader(StringIO(data.decode()))
                        ] == ids
                    else:
                        text = (
                            data.decode()
                            if fmt == "md"
                            else " ".join(
                                page.extract_text()
                                for page in PdfReader(BytesIO(data)).pages
                            )
                        )
                        assert case["id"] in text and all(v in text for v in ids)
                report = f"""# {ref} · {title}

Synthetic review of LAB-{lab:03} · {events[0]["user"]} · {events[0]["device_id"]} · {events[0]["session_id"]}

**Assessment** — {analysis}

**Alternative explanation** — {alternative}

**Analyst decision** — {decision}

## Chronology

| UTC | Event | Source | Action | Status | Count | Linked |
|---|---|---|---|---|---:|---|
"""
                for e in events:
                    report += f"| {e['timestamp']} | {e['event_id']} | {e['source']} | {e['action']} | {e['status']} | {e['count']} | {'Yes' if e['event_id'] in ids else 'Context'} |\n"
                report += (
                    f"\n## Risk and detection evidence\n\n**{case['level']} · {case['score']}/100**. "
                    + ", ".join(f"{k} +{v}" for k, v in case["parts"].items() if v)
                    + ". Risk is a prioritization aid. Technique IDs are hypotheses.\n\n"
                )
                for a in case["alerts"]:
                    report += f"- {a['id']} · {a['severity']} · {a['title']} · {a['technique'] or 'No direct mapping'} · {', '.join(a['evidence'])}\n"
                report += f"\n[Source fixture](../../datasets/{ref}.json) · SHA-256 `{digest(raw)}`\n\nThe case number is a documentation reference. The API allocates a fresh ID. Exported timelines contain linked events only. No live action was taken.\n"
                doc = root / "docs" / "cases" / (ref + ".md")
                if write:
                    doc.parent.mkdir(exist_ok=True, parents=True)
                    doc.write_text(report, encoding="utf8")
                assert doc.read_text(encoding="utf8") == report
                print(
                    ref,
                    case["level"],
                    case["score"],
                    "verified PDF, CSV, Markdown and JSON",
                )


if __name__ == "__main__":
    verify("--write" in sys.argv)
