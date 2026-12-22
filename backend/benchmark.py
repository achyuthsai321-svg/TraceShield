"""Independent synthetic labels. Benchmark only normalization and rule evaluation."""

import time, json, platform, sys, random
from datetime import datetime, UTC, timedelta
from app.engine import normalize, detect

rng = random.Random(42)
base = datetime(2026, 1, 1, tzinfo=UTC)


def generate():
    for n in range(100000):
        item = dict(
            event_id="e" + str(n),
            timestamp=(base + timedelta(seconds=n)).isoformat(),
            user=f"user{n}@example.org",
            source="m365",
            action="send",
            count=rng.randint(1, 25),
        )
        case = n % 1000
        if case < 40:
            item.update(count=rng.randint(95, 165))
        elif case < 60:
            item.update(action="forward", external=True)
        elif case < 80:
            item.update(action="download", count=rng.randint(45, 110))
        elif case < 90:
            item.update(action="share", external=True)
        elif case < 95:
            item.update(count=130)  # legitimate bulk email without exception
        elif case < 110:
            item.update(count=160, approved=True)
        yield item, case < 90


if __name__ == "__main__":
    t = time.perf_counter()
    events = []
    truth = set()
    for item, label in generate():
        if "--write" in sys.argv:
            print(json.dumps(dict(event=item, label=label)))
        if label:
            truth.add(item["event_id"])
        events.append(normalize(item))
    t1 = time.perf_counter()
    hits = {a["evidence"][-1] for a in detect(events)}
    t2 = time.perf_counter()
    if "--write" not in sys.argv:
        print(
            json.dumps(
                dict(
                    scope="Synthetic event-level send, forward, download and share only. Excludes API, DB, queue, UI and I/O.",
                    system=platform.system(),
                    python=platform.python_version(),
                    events=len(events),
                    normalization_s=round(t1 - t, 3),
                    detection_s=round(t2 - t1, 3),
                    events_per_second=round(len(events) / (t2 - t)),
                    tp=len(hits & truth),
                    fp=len(hits - truth),
                    fn=len(truth - hits),
                    tn=len(events) - len(truth | hits),
                    precision=len(hits & truth) / len(hits),
                    recall=len(hits & truth) / len(truth),
                    false_positive_rate=len(hits - truth) / (len(events) - len(truth)),
                ),
                indent=2,
            )
        )
