import json
import os
import secrets
import time
from datetime import UTC, datetime

from argon2 import PasswordHasher
from sqlalchemy import JSON, Column, LargeBinary, String, create_engine, select, text
from sqlalchemy.orm import deferred, Session, declarative_base

from .engine import detect, digest, normalize, score
from .labs import demo

Base = declarative_base()
db = create_engine(
    os.getenv("DATABASE_URL", "sqlite:///traceshield.db"), pool_pre_ping=True
)
ph = PasswordHasher()


class Record(Base):
    __tablename__ = "records"
    scope = Column(String, primary_key=True)
    kind = Column(String, primary_key=True)
    key = Column(String, primary_key=True)
    data = Column(JSON, nullable=False)
    blob = deferred(Column(LargeBinary))


def uid():
    return secrets.token_hex(9)


def now():
    return datetime.now(UTC).isoformat()


def lock(s):
    if db.dialect.name == "postgresql":
        s.execute(text("SELECT pg_advisory_xact_lock(331100)"))
    else:
        s.execute(text("BEGIN IMMEDIATE"))


def get(s, k, id, scope="system"):
    return s.get(Record, (scope, k, id))


def rows(s, k, scope="system"):
    return s.scalars(select(Record).filter_by(scope=scope, kind=k)).all()


def add(s, k, id, data, scope="system", blob=None):
    r = Record(scope=scope, kind=k, key=id, data=data, blob=blob)
    s.add(r)
    return r


def audit(s, user, action, ref="", scope="system"):
    add(
        s,
        "audit",
        uid(),
        dict(at=now(), actor=user, action=action, ref=ref, scope=scope),
    )


def ingest(s, scope, raw, items, actor):
    batch = uid()
    add(s, "raw", batch, dict(at=now(), sha256=digest(raw), actor=actor), scope, raw)
    existing = {r.key: r.data for r in rows(s, "event", scope)}
    results = dict(accepted=0, duplicates=0, rejected=0, batch=batch)
    for n, item in enumerate(items, 1):
        try:
            if not isinstance(item, dict):
                raise ValueError()
            e = normalize(item)
            id = e["event_id"]
            if id in existing:
                if any(existing[id].get(k, "") != v for k, v in e.items()):
                    raise ValueError()
                results["duplicates"] += 1
                continue
            e.update(
                raw_event_id=batch,
                row=n,
                workspace="local",
                environment=scope,
                received=now(),
            )
            existing[id] = e
            add(s, "event", id, e, scope)
            results["accepted"] += 1
        except (TypeError, KeyError, AttributeError, ValueError, OverflowError):
            results["rejected"] += 1
            add(
                s,
                "dead_letter",
                uid(),
                dict(batch=batch, row=n, error="Invalid event or conflicting ID"),
                scope,
            )
    if results["accepted"]:
        correlate(s, scope, list(existing.values()))
        if os.getenv("SEARCH_URL"):
            add(s, "outbox", batch, dict(tries=0, state="pending"), scope)
    audit(s, actor, "import", batch, scope)
    return results


def correlate(s, scope, events):
    feed = {
        r.key: r.data["expires"]
        for r in rows(s, "intel", scope)
        if r.data["expires"] > time.time()
    }
    disabled = [int(r.key) for r in rows(s, "config", scope) if not r.data["enabled"]]
    cases = [r for r in rows(s, "incident", scope) if r.data["status"] != "Closed"]
    known = {r.key for r in rows(s, "alert", scope)}
    for a in detect(events, feed, disabled):
        key = a["id"] + "-" + a["evidence"][-1]
        if key in known:
            continue
        a.update(
            key=key,
            status="New",
            owner="",
            environment=scope,
            workspace="local",
            created=now(),
        )
        ts = datetime.fromisoformat(a["timestamp"]).timestamp()
        matches = [
            c
            for c in cases
            if c.data["user"] == a["user"]
            and max(c.data["end"], ts) - min(c.data["start"], ts) <= 3600
        ]
        if matches:
            c = min(matches, key=lambda c: abs(c.data["end"] - ts))
        else:
            id = "INC-" + uid()[:10].upper()
            c = add(
                s,
                "incident",
                id,
                dict(
                    id=id,
                    user=a["user"],
                    title=a["title"],
                    environment=scope,
                    workspace="local",
                    owner="",
                    status="Open",
                    created=now(),
                    start=ts,
                    end=ts,
                    alerts=[],
                    timeline=[],
                    history=[],
                ),
                scope,
            )
            cases.append(c)
        a["incident"] = c.key
        add(s, "alert", key, a, scope)
        d = c.data
        alerts = d["alerts"] + [a]
        risk = score(alerts)
        c.data = dict(
            d,
            **risk,
            start=min(ts, d["start"]),
            end=max(ts, d["end"]),
            alerts=alerts,
            title=a["title"] if a["id"] == "TS-025" else d["title"],
            timeline=list(dict.fromkeys(d["timeline"] + a["evidence"])),
            history=d["history"]
            + [
                dict(
                    at=now(),
                    action="Linked " + key,
                    actor="engine",
                    score=risk["score"],
                )
            ],
        )


def setup():
    Base.metadata.create_all(db)
    with Session(db) as s, s.begin():
        lock(s)
        if not get(s, "user", "admin"):
            for role in ("admin", "l1", "l2", "manager"):
                pw = os.environ.get("TS_" + role.upper() + "_PASSWORD", "")
                if len(pw) < 14:
                    raise RuntimeError("Run setup to generate local passwords first")
                add(s, "user", role, dict(role=role, password=ph.hash(pw), active=True))
            data = demo()
            ingest(s, "demo", json.dumps(data).encode(), data, "setup")
