"""Pure, event-time detection functions. No network or database calls."""

import csv
import hashlib
import io
import json
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class Event(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, allow_inf_nan=False)
    event_id: str = Field(min_length=1, max_length=128, pattern=r"^[\w.@:+-]+$")
    source: Literal[
        "identity",
        "email",
        "windows",
        "sysmon",
        "entra",
        "m365",
        "wazuh",
        "firewall",
        "cloud",
        "endpoint",
        "dns",
    ]
    timestamp: AwareDatetime
    user: str = Field(min_length=1, max_length=160)
    action: str = Field(min_length=1, max_length=80)
    status: Literal["success", "failure", "observed"] = "observed"
    source_ip: IPvAnyAddress | None = None
    device_id: str = Field(default="", max_length=128)
    session_id: str = Field(default="", max_length=128)
    message_id: str = Field(default="", max_length=128)
    domain: str = Field(default="", max_length=253, pattern=r"^[a-zA-Z0-9.-]*$")
    sha256: str = Field(default="", pattern=r"^(?:[a-fA-F0-9]{64})?$")
    count: int = Field(default=1, ge=1, le=10**8)
    confidence: float = Field(default=1, ge=0, le=1)
    external: bool = False
    unusual: bool = False
    new_device: bool = False
    approved: bool = False

    @field_validator("device_id", "session_id", "message_id", "action", "user")
    @classmethod
    def printable(cls, x):
        if not x.isprintable() and x:
            raise ValueError("Control characters")
        return x

    @field_validator("action", "user", "domain", "sha256")
    @classmethod
    def lower(cls, x):
        return x.casefold()

    @field_validator("timestamp")
    @classmethod
    def utc(cls, x):
        return x.astimezone(UTC)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def normalize(raw):
    d = dict(raw)
    if "agent" in d and "rule" in d:
        a = d["agent"]
        w = d.get("data", {}).get("win", {})
        ed = w.get("eventdata", {})
        code = str(w.get("system", {}).get("eventID", ""))
        extra = d.get("data", {})
        groups = d["rule"].get("groups", [])
        mapped = "authentication_failed" in groups or "authentication_success" in groups
        source = ed.get("ipAddress") or extra.get("srcip")
        d = dict(
            source="wazuh",
            event_id=str(d["id"]),
            timestamp=d["timestamp"],
            device_id=a["name"],
            unusual=int(d["rule"].get("level", 0)) >= 10,
            user=ed.get("targetUserName")
            or ed.get("user")
            or extra.get("dstuser")
            or extra.get("srcuser")
            or "host-" + a["name"],
            source_ip=source if source not in ("-", "") else None,
            action={
                "4624": "login",
                "4625": "login",
                "1": "process",
                "3": "network",
                "11": "file",
                "22": "dns",
            }.get(code, "login" if mapped else "endpoint_alert"),
            status={"4624": "success", "4625": "failure"}.get(
                code,
                "failure"
                if "authentication_failed" in groups
                else "success"
                if mapped
                else "observed",
            ),
        )
    elif "userPrincipalName" in d:
        d = dict(
            source="entra",
            event_id=d["id"],
            timestamp=d["createdDateTime"],
            user=d["userPrincipalName"],
            source_ip=d["ipAddress"],
            action="login",
            device_id=d.get("deviceDetail", {}).get("deviceId", ""),
            status="success" if int(d["status"]["errorCode"]) == 0 else "failure",
        )
    elif "EventID" in d:
        code = str(d["EventID"])
        d = dict(
            source="windows" if code in ("4624", "4625") else "sysmon",
            event_id="win-"
            + digest(
                json.dumps(
                    [
                        d["Computer"],
                        d.get("Channel", ""),
                        code,
                        str(d["EventRecordID"]),
                        d["TimeCreated"],
                    ]
                ).encode()
            )[:32],
            unusual=d.get("unusual", False),
            timestamp=d["TimeCreated"],
            user=d.get("TargetUserName") or d.get("User"),
            device_id=d["Computer"],
            source_ip=d.get("IpAddress") or None,
            action={
                "4624": "login",
                "4625": "login",
                "1": "process",
                "3": "network",
                "11": "file",
                "22": "dns",
            }.get(code, "other"),
            status={"4624": "success", "4625": "failure"}.get(code, "observed"),
        )
    elif "Operation" in d:
        d = dict(
            source="m365",
            event_id=d["Id"],
            timestamp=d["CreationTime"],
            user=d["UserId"],
            action={
                "New-InboxRule": "inbox_rule",
                "MailItemsAccessed": "mailbox",
                "Send": "send",
                "FileDownloaded": "download",
            }.get(d["Operation"], "other"),
            unusual=d.get("unusual", False),
            count=d.get("count", 1),
        )
    e = Event.model_validate(d).model_dump(mode="json")
    e.update(
        event_type="authentication" if e["action"] == "login" else e["source"],
        schema_version="1.0",
    )
    return e


def parse(data, fmt):
    s = data.decode("utf-8-sig")
    if fmt == "csv":
        return [
            {k: v for k, v in r.items() if v != ""}
            for r in csv.DictReader(io.StringIO(s), strict=True)
        ]
    if fmt == "jsonl":

        def line(l):
            try:
                return json.loads(l)
            except ValueError:
                return None

        return [line(l) for l in s.splitlines() if l.strip()]
    if fmt != "json":
        raise ValueError()
    x = json.loads(s)
    return x if isinstance(x, list) else [x]


weights = dict(identity=15, device=10, email=25, data=20, outbound=20, intel=10)
# Title, risk category, technique hypothesis, action, predicate, review guidance
spec = """Repeated failed authentication|identity|T1110|login|5 failures in 10 minutes|Check expired credentials
Unusual sign-in location|identity|T1078|login|successful and unusual|Check travel and VPN
Unrecognized device login|device|T1078|login|success on new device|Verify device enrollment
Login after failures|identity|T1078|login|success after 5 failures within 10 minutes|Check password resets
Unexpected MFA change|identity|T1098|mfa_change|unusual|Verify recovery ticket
External mailbox forwarding|email|T1114.003|forward|external|Check approved delegates
Suspicious inbox rule|email|T1564.008|inbox_rule|unusual|Review filtering policy
Abnormal email sending|outbound|T1534|send|count >= 100|Check newsletters
Unusual mailbox access|identity|T1114.002|mailbox|unusual|Verify delegated access
Suspicious application consent|identity|T1528|consent|unusual|Review approved apps
Privilege assignment|identity|T1098|grant|unusual|Check change ticket
Sensitive document access|data|T1530|document|unusual|Verify project membership
Bulk file download|data|T1530|download|count >= 50|Check synchronization
Security monitoring disabled|device|T1562.001|disable_monitoring|successful|Check maintenance
Endpoint reporting interruption|device||heartbeat_gap|count >= 15 minutes|Check power state
Unexpected account creation|identity|T1136|create_account|unusual|Verify onboarding
Unusual administration|identity|T1078|admin|unusual|Review scheduled work
Suspicious DNS activity|outbound|T1071.004|dns|unusual|Check service discovery
Local indicator match|intel||any|IP, domain or SHA-256 in active feed|Check feed validity
External file sharing|outbound|T1567|share|external|Verify partner agreement
Dormant account activity|identity|T1078|dormant_login|successful|Check return from leave
Service account activity|identity|T1078|service_login|unusual|Confirm maintenance
Multiple affected identities|identity|T1110.003|login|3 distinct failed users per IP within 10 minutes|Check shared gateway
Suspicious session|identity|T1550.004|session|unusual|Check roaming clients
Possible identity compromise|email|T1114.003|forward|external after anomalous login within 30 minutes|Confirm both actions with owner
Account reactivation|identity|T1098|reactivate|unusual|Check HR reinstatement
Off-hours sign-in|identity|T1078|after_hours_login|unusual|Verify shift schedule and time zone
MFA removal|identity|T1098|remove_mfa|unusual|Check helpdesk approval
Administrative session anomaly|identity|T1078|admin_login|unusual|Confirm privileged access window
New mailbox delegate|email|T1098.002|delegate|unusual|Check assistant coverage
Bulk mailbox deletion|email|T1070.008|delete_mail|count >= 100|Check retention policy
External recipient burst|outbound||external_recipients|count >= 50|Verify distribution list
Unusual process creation|device||process|unusual|Compare signer and parent against baseline
Protected file modification|data||protected_file|unusual|Compare change ticket and baseline hash
Unexpected endpoint shutdown|device|T1529|shutdown|unusual|Verify patch schedule
Blocked connection burst|outbound||blocked_connections|count >= 100|Check firewall changes
Failed DNS lookup burst|outbound||dns_errors|count >= 50|Check resolver health
Cloud trust change|identity|T1484.002|trust_change|unusual|Check approved federation changes
Bulk mailbox reads|email|T1114.002|read_mail|count >= 150|Check migration tasks
Removable media connected|device||usb_connect|unusual|Check device enrollment"""
rules = {}
for i, line in enumerate(spec.splitlines(), 1):
    title, category, technique, action, condition, review = line.split("|")
    rules[i] = dict(
        id=f"TS-{i:03}",
        title=title,
        category=category,
        technique=technique,
        action=action,
        condition=condition,
        review=review,
        severity="Critical"
        if i == 25
        else "Medium"
        if i in (1, 2, 3, 9, 15, 18, 21, 26, 27, 32, 33, 35, 36, 37, 40)
        else "High",
        version=1,
    )


def detect(events, feed=None, disabled=()):
    failures = defaultdict(deque)
    ips = defaultdict(deque)
    logins = {}
    alerts = []
    for e in sorted(
        events, key=lambda x: (datetime.fromisoformat(x["timestamp"]), x["event_id"])
    ):
        t = datetime.fromisoformat(e["timestamp"]).timestamp()
        u = e["user"]
        ip = e["source_ip"]
        a = e["action"]
        s = e["status"]

        def hit(i, prior=()):
            if i not in disabled:
                ev = [*prior, e]
                alerts.append(
                    dict(
                        **rules[i],
                        timestamp=e["timestamp"],
                        user=u,
                        evidence=[x["event_id"] for x in ev],
                        confidence=min(x["confidence"] for x in ev),
                    )
                )

        if feed and any(
            v and t < feed.get(v, float("-inf"))
            for v in (ip, e.get("domain"), e.get("sha256"))
        ):
            hit(19)
        if e["approved"]:
            continue
        if a == "login":
            f = failures[u]
            p = ips[ip]
            for q in (f, p):
                while q and t - q[0][0] > 600:
                    q.popleft()
            if s == "failure":
                if len(f) == 4:
                    hit(1, [x for _, x in f])
                f.append((t, e))
                if ip:
                    others = {x["user"]: x for _, x in p}
                    if len(others) == 2 and u not in others:
                        hit(23, others.values())
                    p.append((t, e))
            if s == "success":
                if e["unusual"]:
                    hit(2)
                if e["new_device"]:
                    hit(3)
                if len(f) >= 5:
                    hit(4, [x for _, x in list(f)[-5:]])
                if e["unusual"] or e["new_device"] or len(f) >= 5:
                    logins[u] = (t, e)
                f.clear()
        if s == "failure":
            continue
        if (
            a == "forward"
            and e["external"]
            and u in logins
            and 0 < t - logins[u][0] <= 1800
        ):
            hit(25, [logins[u][1]])
        for i, r in rules.items():
            if i in (1, 2, 3, 4, 19, 23, 25) or r["action"] != a:
                continue
            match = r["condition"]
            if (
                (match == "unusual" and e["unusual"])
                or (match == "external" and e["external"])
                or (match == "successful" and s == "success")
                or (match.startswith("count") and e["count"] >= int(match.split()[2]))
            ):
                hit(i)
    return alerts


def score(alerts):
    parts = {
        k: round(
            w * max((a["confidence"] for a in alerts if a["category"] == k), default=0),
            2,
        )
        for k, w in weights.items()
    }
    n = min(100, round(sum(parts.values()), 2))
    return dict(
        score=n,
        parts=parts,
        level=["Low", "Medium", "High", "Critical"][min(3, int(n // 25))],
    )
