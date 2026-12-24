import csv
import json
import textwrap
from io import BytesIO, StringIO

from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, DecodedStreamObject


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
    # Only text is emitted. Hex strings keep all untrusted values out of PDF syntax.
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Courier"),
            NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
        }
    )
    wrapped = [part for line in lines for part in (textwrap.wrap(line, 86) or [""])]
    for start in range(0, len(wrapped), 45):
        page = writer.add_blank_page(width=595, height=842)
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})}
        )
        stream = DecodedStreamObject()
        ops = ["BT /F1 10 Tf 16 TL 38 790 Td"]
        for part in wrapped[start : start + 45]:
            ops.append("<" + part.encode("cp1252", "replace").hex() + "> Tj T*")
        ops.append("ET")
        stream.set_data("\n".join(ops).encode("ascii"))
        page.replace_contents(stream)
    writer.write(out)
    return out.getvalue()
