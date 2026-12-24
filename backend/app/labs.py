from datetime import UTC, datetime, timedelta

from .engine import detect, normalize, score

catalog = [
    ("Suspicious login", "location", "identity"),
    ("Phishing email", "phish inbox_rule", "email"),
    ("Sign-in during travel", "location confirm", "benign"),
    ("Unrecognized device", "device", "identity"),
    ("Mailbox forwarding", "forward", "email"),
    ("Cloud application consent", "consent", "identity"),
    ("Abnormal file access", "document download", "data"),
    ("Privilege changes", "grant admin", "identity"),
    ("Monitoring interruption", "heartbeat_gap", "endpoint"),
    ("Multiple affected accounts", "spray", "identity"),
    (
        "Business email compromise",
        "fail location inbox_rule forward send download",
        "email",
    ),
    ("Insider data exposure", "document download share", "data"),
    ("Multi-source identity incident", "device grant session document", "identity"),
    ("Cloud account compromise", "location consent grant share", "identity"),
    ("Misleading alerts", "noise confirm location inbox_rule forward send", "email"),
    (
        "Endpoint investigation",
        "process protected_file disable_monitoring heartbeat_gap",
        "endpoint",
    ),
    ("Mailbox delegation", "delegate read_mail delete_mail", "email"),
    ("Identity recovery review", "reactivate remove_mfa admin_login", "identity"),
    ("Removable storage investigation", "usb_connect document share", "data"),
    ("Federation incident", "after_hours_login trust_change grant", "identity"),
]
playbooks = {
    "identity": [
        "Validate sign-in and device ownership",
        "Check session history and MFA changes",
        "Request a simulated session revocation",
    ],
    "email": [
        "Preserve headers and mailbox audit records",
        "Verify forwarding destination and payment changes independently",
        "Request a simulated forwarding suspension",
    ],
    "data": [
        "Identify affected files and recipients",
        "Verify access authorization",
        "Request simulated sharing restriction",
    ],
    "endpoint": [
        "Verify last agent heartbeat",
        "Check planned maintenance",
        "Request simulated agent recovery",
    ],
    "benign": ["Record independent confirmation", "Document the reason for closure"],
}


def scenario(i, user="finance.user@example.org", offset=0):
    events = []

    def emit(action, source="entra", **fields):
        n = len(events)
        events.append(
            normalize(
                dict(
                    event_id=f"EVT-{offset * 100 + n + 101:05}",
                    timestamp=(
                        datetime(2026, 12, 22, 9, tzinfo=UTC)
                        + timedelta(minutes=offset * 12 + n)
                    ).isoformat(),
                    user=fields.pop("user", user),
                    source=source,
                    source_ip=fields.pop("source_ip", "192.0.2.25"),
                    action=action,
                    status=fields.pop("status", "success"),
                    session_id=f"S-{offset + 17}",
                    device_id=f"WS-{offset + 41}",
                    **fields,
                )
            )
        )

    emit("login", source_ip="192.0.2.10")
    for a in catalog[i - 1][1].split():
        if a == "fail":
            for _ in range(5):
                emit("login", status="failure")
        elif a == "spray":
            for name in ("sales@example.org", "hr@example.org", user):
                emit("login", user=name, status="failure")
        elif a in ("location", "device", "noise"):
            emit(
                "login",
                unusual=a != "device",
                new_device=a != "noise",
                user="travel@example.org" if a == "noise" else user,
            )
        elif a == "confirm":
            emit("travel_confirmed", user="travel@example.org" if i == 15 else user)
        else:
            emit(
                a,
                "m365"
                if a
                in (
                    "phish",
                    "inbox_rule",
                    "forward",
                    "send",
                    "delegate",
                    "read_mail",
                    "delete_mail",
                )
                else "sysmon"
                if a in ("process", "protected_file", "usb_connect")
                else "wazuh"
                if a in ("heartbeat_gap", "disable_monitoring")
                else "cloud",
                unusual=True,
                external=a in ("forward", "share"),
                count={
                    "send": 125,
                    "download": 70,
                    "heartbeat_gap": 22,
                    "read_mail": 180,
                    "delete_mail": 130,
                }.get(a, 1),
            )
    return events


def demo():
    return sum(
        [
            scenario(n, name + "@example.org", k)
            for k, (n, name) in enumerate(
                [
                    (11, "finance.user"),
                    (7, "ravi"),
                    (4, "maya"),
                    (12, "operations"),
                    (9, "host07"),
                    (8, "it.admin"),
                    (5, "payroll"),
                ]
            )
        ],
        [],
    )


def grade(i, answer):
    events = scenario(i)
    alerts = detect(events)
    expected = {x for a in alerts for x in a["evidence"]}
    if i in (3, 15):
        expected.update(
            e["event_id"] for e in events if e["action"] == "travel_confirmed"
        )
    chosen = set(answer.evidence)
    kind = catalog[i - 1][2]
    level = score(alerts)["level"]
    marks = dict(
        classification=20 * (kind == answer.kind),
        evidence=round(25 * len(expected & chosen) / max(1, len(expected | chosen))),
        severity=15 * (level == answer.level),
        completeness=5
        * sum(bool(x.strip()) for x in (answer.scope, answer.gaps, answer.next_step)),
        escalation=15 * (answer.escalate == (kind != "benign")),
        report=5 * (len(answer.report.strip()) >= 60)
        + 5 * any(x in answer.report for x in expected),
    )
    return dict(
        total=sum(marks.values()),
        marks=marks,
        expected=sorted(expected),
        kind=kind,
        level=level,
        guide=playbooks[kind],
        submission=answer.model_dump(),
    )
