"""Run against a dedicated empty lab only, via scripts/live-lab.sh."""

import os, time, sys, json
from concurrent.futures import ThreadPoolExecutor
import httpx
from app.worker import deliver
from app.wazuh import pages
from app.store import db, Session, rows
from sqlalchemy import text


def send(i):
    alerts = [
        dict(
            agent={"name": f"node-{i}"},
            rule={"id": "5715", "level": 3, "groups": ["authentication_success"]},
            id=f"W-{i}-{n}",
            timestamp="2026-12-24T09:45:00Z",
            data={"srcip": "192.0.2.43", "dstuser": f"user-{n}"},
        )
        for n in range(size)
    ]
    start = time.monotonic()
    r = c.post("/api/v1/events/ingest", json=alerts).raise_for_status().json()
    assert r["accepted"] == size and not r["rejected"]
    return round(time.monotonic() - start, 3)


if __name__ == "__main__":
    if os.getenv("TS_DISPOSABLE") != "yes":
        sys.exit("Only run via the isolated live lab script")
    count, size = map(int, sys.argv[1:])
    search = os.environ["SEARCH_URL"]
    with httpx.Client(
        base_url="http://127.0.0.1:18188",
        headers={"x-traceshield": "1", "x-environment": "imports"},
        trust_env=False,
        timeout=240,
    ) as c:
        c.headers["x-csrf"] = (
            c.post(
                "/api/v1/auth/login",
                json={"name": "l1", "password": os.environ["TS_L1_PASSWORD"]},
            )
            .raise_for_status()
            .json()["csrf"]
        )
        # Test the Wazuh reader over a real, disposable OpenSearch scroll.
        with httpx.Client(base_url=search, trust_env=False, timeout=60) as source:
            lines = []
            for i in range(405):
                lines.extend(
                    [
                        json.dumps({"index": {"_index": "wazuh-alerts-lab"}}),
                        json.dumps(
                            dict(
                                agent={"name": "sample"},
                                rule={"level": 3},
                                timestamp="2026-12-24T09:00:00Z",
                                id=str(i),
                            )
                        ),
                    ]
                )
            assert (
                not source.post(
                    "/_bulk?refresh=true",
                    content="\n".join(lines) + "\n",
                    headers={"content-type": "application/x-ndjson"},
                )
                .raise_for_status()
                .json()["errors"]
            )
            assert [len(b) for b in pages(source, "2026-12-24", "2026-12-25")] == [
                200,
                200,
                5,
            ]
        start = time.monotonic()
        with ThreadPoolExecutor(4) as pool:
            durations = list(pool.map(send, range(count)))
        accepted = time.monotonic() - start
        for n in range(120):
            if n % 4 == 0:
                deliver.delay()
            time.sleep(1)
            with Session(db) as s:
                jobs = rows(s, "outbox", "imports")
                if len(jobs) == count and all(
                    j.data["state"] == "delivered" for j in jobs
                ):
                    break
        else:
            raise RuntimeError("Projection did not drain")
        with Session(db) as s:
            stored = s.scalar(
                text(
                    "select count(*) from records where scope='imports' and kind='event'"
                )
            )
        c.post(search + "/ts-imports/_refresh").raise_for_status()
        indexed = (
            c.get(search + "/ts-imports/_count").raise_for_status().json()["count"]
        )
        assert stored == indexed == count * size
        print(
            json.dumps(
                dict(
                    workers=4,
                    batches=count,
                    batch_size=size,
                    accepted_seconds=round(accepted, 3),
                    through_projection_seconds=round(time.monotonic() - start, 3),
                    max_request_seconds=max(durations),
                    stored=stored,
                    indexed=indexed,
                ),
                indent=2,
            )
        )
