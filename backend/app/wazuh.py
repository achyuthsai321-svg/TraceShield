"""Read a bounded Wazuh Indexer snapshot using a read-only TLS account."""

import argparse
from getpass import getpass
import os
import ssl
from urllib.parse import urlsplit
import httpx


def pages(source, since, until):
    scroll = None
    try:
        data = (
            source.post(
                "/wazuh-alerts-*/_search?scroll=2m",
                json={
                    "size": 200,
                    "sort": ["_doc"],
                    "query": {"range": {"timestamp": {"gte": since, "lt": until}}},
                },
            )
            .raise_for_status()
            .json()
        )
        while True:
            scroll = data.get("_scroll_id")
            if data.get("timed_out") or data.get("_shards", {}).get("failed"):
                raise RuntimeError("Incomplete index response. Repeat the window.")
            hits = data["hits"]["hits"]
            if not hits:
                break
            yield [hit["_source"] for hit in hits]
            if not scroll:
                raise RuntimeError("Missing scroll ID")
            data = (
                source.post(
                    "/_search/scroll", json={"scroll": "2m", "scroll_id": scroll}
                )
                .raise_for_status()
                .json()
            )
    finally:
        if scroll:
            source.request(
                "DELETE", "/_search/scroll", json={"scroll_id": [scroll]}
            ).raise_for_status()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("since")
    parser.add_argument("until")
    args = parser.parse_args()
    url = os.environ["WAZUH_INDEXER"]
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or not parsed.hostname
        or parsed.query
        or parsed.fragment
    ):
        parser.error("Use an HTTPS URL without credentials, query or fragment.")
    context = ssl.create_default_context(cafile=os.environ["WAZUH_CA"])
    identity = (input("Read-only index user: "), getpass("Index password: "))
    with (
        httpx.Client(
            base_url=url, auth=identity, verify=context, trust_env=False, timeout=60
        ) as index,
        httpx.Client(
            base_url="http://127.0.0.1:8000/api/v1/",
            headers={"x-environment": "imports", "x-traceshield": "1"},
            trust_env=False,
            timeout=90,
        ) as lab,
    ):
        lab.headers["x-csrf"] = (
            lab.post(
                "auth/login",
                json={
                    "name": input("TraceShield analyst: "),
                    "password": getpass("Password: "),
                    "otp": getpass("Authenticator code if enabled: "),
                },
            )
            .raise_for_status()
            .json()["csrf"]
        )
        try:
            for batch in pages(index, args.since, args.until):
                print(lab.post("events/ingest", json=batch).raise_for_status().json())
        finally:
            lab.post("auth/logout")


if __name__ == "__main__":
    main()
