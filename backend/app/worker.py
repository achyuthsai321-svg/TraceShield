"""Optional OpenSearch projection. Authoritative rows stay in SQL."""

import json, os, time
import httpx
from celery import Celery
from sqlalchemy.orm import Session
from sqlalchemy import select
from .store import db, Record, add, now, uid

app = Celery("projection", broker=os.getenv("BROKER", "redis://redis:6379/0"))
app.conf.beat_schedule = {"deliver": dict(task="index.pending", schedule=15.0)}


@app.task(name="index.pending")
def deliver():
    if not os.getenv("SEARCH_URL"):
        return
    with Session(db) as s, s.begin():
        jobs = s.scalars(
            select(Record)
            .where(
                Record.kind == "outbox", Record.data["state"].as_string() == "pending"
            )
            .with_for_update(skip_locked=True)
            .limit(5)
        ).all()
        for job in jobs:
            if job.data.get("retry", 0) > time.time():
                continue
            stream = []
            for r in s.scalars(
                select(Record).where(
                    Record.scope == job.scope,
                    Record.kind == "event",
                    Record.data["raw_event_id"].as_string() == job.key,
                )
            ):
                stream.extend(
                    [
                        json.dumps(
                            {"index": {"_index": "ts-" + job.scope, "_id": r.key}}
                        ),
                        json.dumps(r.data),
                    ]
                )
            try:
                res = httpx.post(
                    os.environ["SEARCH_URL"] + "/_bulk",
                    content="\n".join(stream) + "\n",
                    headers={"Content-Type": "application/x-ndjson"},
                    timeout=8,
                    trust_env=False,
                ).raise_for_status()
                if res.json()["errors"]:
                    raise ValueError()
                job.data = dict(job.data, state="delivered", at=now())
            except (httpx.HTTPError, KeyError, ValueError, TypeError):
                n = job.data["tries"] + 1
                job.data = dict(
                    tries=n,
                    state="failed" if n >= 5 else "pending",
                    retry=time.time() + 2**n * 10,
                )
                if n >= 5:
                    add(
                        s,
                        "dead_letter",
                        uid(),
                        dict(batch=job.key, error="Search indexing failed"),
                        job.scope,
                    )
