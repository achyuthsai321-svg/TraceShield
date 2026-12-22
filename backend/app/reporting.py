import csv
import json
import textwrap
from io import BytesIO, StringIO

from reportlab.pdfgen.canvas import Canvas


def export(case, events, fmt):
    if fmt == "json":
        return json.dumps(dict(case=case, events=events), indent=2).encode()
    if fmt == "csv":
        out = StringIO()
        w = csv.writer(out)
        keys = [
            "timestamp",
            "event_id",
            "source",
            "user",
            "action",
            "status",
            "device_id",
            "source_ip",
        ]
        w.writerow(keys)
        for e in events:
            w.writerow(
                [
                    (
                        "'" + str(e[k])
                        if str(e[k]).lstrip().startswith(("=", "+", "-", "@"))
                        else e[k]
                    )
                    for k in keys
                ]
            )
        return out.getvalue().encode()
    lines = [
        "TraceShield / " + case["id"],
        case["environment"] + " | " + case["user"],
        case["title"],
        f"{case['level']} / {case['score']} points / {case['status']}",
        "Owner " + (case["owner"] or "unassigned"),
        "",
        "Detections",
    ]
    lines.extend(
        a["id"] + " " + a["title"] + " / " + ", ".join(a["evidence"])
        for a in case["alerts"]
    )
    lines += (
        ["", "Evidence (UTC)"]
        + [
            " ".join(
                e[k] for k in ("timestamp", "event_id", "user", "action", "status")
            )
            for e in events
        ]
        + ["", "Analyst activity"]
        + [
            h["at"] + " " + h["actor"] + " " + h["action"] + " " + h.get("note", "")
            for h in case["history"]
        ]
    )
    if fmt == "md":
        return ("# " + "\n\n".join(x.replace("<", "&lt;") for x in lines)).encode()
    out = BytesIO()
    p = Canvas(out)
    y = 790
    for line in lines:
        for part in textwrap.wrap(line, 83) or [""]:
            if y < 45:
                p.showPage()
                y = 790
            p.setFont("Helvetica", 11)
            p.drawString(38, y, part)
            y -= 16
    p.save()
    return out.getvalue()
