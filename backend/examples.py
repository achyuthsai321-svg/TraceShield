"""Regenerate public demo fixtures, API schema and sample incident reports."""

from app.labs import scenario, catalog
from app.engine import rules, detect, score
from app.reporting import export
from app.main import app
from pathlib import Path
import json, csv

root = Path(__file__).resolve().parent.parent


def save(path, obj):
    (root / path).write_text(json.dumps(obj, indent=2), encoding="utf8")


save("docs/openapi.json", app.openapi())
save("detection-rules/catalog.json", list(rules.values()))
ev = scenario(11)
save("datasets/finance.json", ev)
(root / "datasets/mixed.jsonl").write_text(
    "\n".join(json.dumps(e) for e in scenario(7, offset=3)) + "\n{}\n"
)
with (root / "datasets/endpoint.csv").open("w", newline="") as f:
    e = scenario(9, offset=5)
    w = csv.DictWriter(f, fieldnames=list(e[0]))
    w.writeheader()
    w.writerows(e)
save(
    "datasets/wazuh.json",
    dict(
        id="W-1",
        agent=dict(name="host01"),
        rule=dict(id="demo"),
        timestamp="2026-12-22T09:10:00Z",
        data=dict(
            win=dict(
                system=dict(eventID="4625"),
                eventdata=dict(targetUserName="alex", ipAddress="192.0.2.5"),
            )
        ),
    ),
)
a = detect(ev)
case = dict(
    id="INC-SAMPLE",
    title="Possible identity compromise",
    user=ev[0]["user"],
    environment="demo",
    status="Escalated",
    owner="l1",
    alerts=a,
    history=[
        dict(
            actor="l1",
            at="2026-12-22T09:15:00Z",
            action="Escalation",
            note="Verify forwarding with the mailbox owner using an independent channel. No live action was taken.",
        )
    ],
    **score(a),
)
for ext in ("pdf", "json", "md", "csv"):
    (root / "docs/sample-reports" / ("finance." + ext)).write_bytes(
        export(case, ev, ext)
    )
