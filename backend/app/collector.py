"""Read complete lines from one authorized local JSONL export into Imports."""

import argparse
import hashlib
from getpass import getpass
import json
from pathlib import Path
import time

import httpx


def transfer(path, checkpoint, client):
    saved = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    with path.open("rb") as f:
        import os

        stat = os.fstat(f.fileno())
        identity = [str(path.resolve()), stat.st_dev, stat.st_ino]
        if saved.get("identity") == identity and stat.st_size >= saved["position"]:
            f.seek(max(0, saved["position"] - 4096))
            tail = f.read(min(saved["position"], 4096))
            if hashlib.sha256(tail).hexdigest() != saved.get("tail"):
                f.seek(0)
        batch = bytearray()
        for _ in range(250):
            row = f.readline(1_000_001)
            if len(row) > 1_000_000:
                raise ValueError("Row exceeds 1 MB. Split or review the export.")
            if not row.endswith(b"\n"):
                break
            batch.extend(row)
            position = f.tell()
            if len(batch) >= 3_500_000:
                break
        if batch:
            f.seek(max(0, position - 4096))
            fingerprint = hashlib.sha256(f.read(min(4096, position))).hexdigest()
    if not batch:
        return None
    result = (
        client.post(
            "events/import",
            files={"file": ("collector.jsonl", bytes(batch), "application/x-ndjson")},
        )
        .raise_for_status()
        .json()
    )
    tmp = checkpoint.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(dict(identity=identity, position=position, tail=fingerprint))
    )
    tmp.replace(checkpoint)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    from hashlib import sha256

    key = sha256(str(args.path.resolve()).encode()).hexdigest()
    state = Path(".collector")
    state.mkdir(exist_ok=True, mode=0o700)
    with httpx.Client(
        base_url="http://127.0.0.1:8000/api/v1/",
        trust_env=False,
        timeout=60,
        headers={"X-TraceShield": "1", "X-Environment": "imports"},
    ) as c:
        login = c.post(
            "auth/login",
            json=dict(
                name=input("Analyst username: "),
                password=getpass(),
                otp=getpass("Authenticator code if enabled: "),
            ),
        ).raise_for_status()
        c.headers["X-CSRF"] = login.json()["csrf"]
        try:
            while True:
                try:
                    result = transfer(args.path, state / (key + ".json"), c)
                except (FileNotFoundError, httpx.TransportError):
                    if not args.follow:
                        raise
                    time.sleep(3)
                    continue
                if result:
                    print(result, flush=True)
                elif args.follow:
                    time.sleep(2)
                else:
                    break
        finally:
            c.post("auth/logout")


if __name__ == "__main__":
    main()
