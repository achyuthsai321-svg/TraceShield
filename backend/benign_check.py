"""Evaluate a limited independent sample without retaining names or raw messages."""

import csv, re, json, sys, hashlib
from datetime import datetime, UTC
from pathlib import Path
from app.engine import normalize, detect

p = Path(sys.argv[1])
events = []
names = {}
with p.open() as fp:
    for row in csv.DictReader(fp):
        match = re.search(r"session opened for user (\S+)", row["Content"])
        if not match:
            continue
        user = names.setdefault(match[1], f"identity-{len(names)}")
        when = datetime.strptime(
            "2024 " + row["Month"] + " " + row["Date"] + " " + row["Time"],
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=UTC)
        events.append(
            normalize(
                dict(
                    event_id=row["LineId"],
                    timestamp=when,
                    user=user,
                    source="identity",
                    action="login",
                    status="success",
                )
            )
        )
assert events
print(
    json.dumps(
        dict(
            dataset="Loghub Linux_2k.log_structured.csv",
            sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
            session_openings=len(events),
            identities=len(names),
            alerts=len(detect(events)),
        ),
        indent=2,
    )
)
