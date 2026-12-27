# Submission verification · 27 December 2026

**Decision** · 1.0.0rc1 is a local lab candidate. Stable release is gated by the items in [the submission guide](../submission.md). The previous Windows results do not establish Windows support for this revision.

| Requested task | Result and limits |
|---|---|
| MFA | TOTP enrollment with password confirmation, encrypted seed, replay rejection and server-side verification. Two Chromium walkthroughs included sign-out and a second login. Optional per account. |
| Recovery | Six hashed single-use codes, password replacement, session revocation and lost-device flow tested. Requires prior enrollment. |
| Wazuh | HTTPS Indexer client and local JSONL reader. Tested query pagination over 405 simulated records on actual OpenSearch and normalized synthetic authentication and Windows records. The Wazuh manager package required an unavailable Wazuh service identity. Real agent-to-manager testing remains open. |
| Redis, Celery, OpenSearch | Started native Redis 7.4.6, Celery 5.7.0 and OpenSearch 2.19.3 processes on Linux. Tested HTTP ingestion, task delivery, indexing and final counts. The script dispatches work after ingestion. Compose and periodic scheduling remain separate acceptance checks. |
| Rotation and restart | Covered rename/recreate, same-size truncation, partial last line, denied upload and lost HTTP acknowledgement. The reader does not drain a rotated file that has already vanished. |
| Independent legitimate traffic | [Loghub Linux](https://github.com/logpai/loghub/tree/master/Linux) supplied 123 session-open records across four identities. No alerts on this subset. Selected by log text, without independent benign labels. A fixed year and UTC are supplied for parsing. It cannot establish precision or false-positive rate across the catalog. |
| Correlation | Cross-account device, session and message context plus IP corroboration. Separate incident records remain intact. The test excludes an IP-only neighbor. |
| Evidence | SQL update and delete guards tested across five record types. Attachment history includes a parent digest and branch protection. External WORM storage and privileged tamper resistance remain open. |
| Ollama | Real CPU inference with qwen2.5:0.5b. Preliminary prose confused successful downloads with failures and treated a gap as a count. The final system only accepts referenced IDs and renders facts directly. Two final evaluations produced matching outputs for three cases. [Results](ollama.json) |
| Concurrent ingestion | Four clients, 25 batches of 4,000 Wazuh-shaped sign-in records per trial. SQLite serializes writes. Both trials reached 100,000 SQL and index records in 86.284 and 95.721 seconds. Maximum request times were 38.268 and 37.398 seconds. Counts verify delivery, not full document equality. Slow requests remain material. This is a short stress test, not a multi-hour soak. |
| Security assessment | Internal checks only. npm audit and pip-audit reported no known issues in the tested sets. Bandit reported a possible all-interface bind in store.py. Review found a string used to exclude unspecified addresses from case matching, with no network bind. No independent audit, image scan or sign-off. |
| Stable release | Withheld. The latest code is a release candidate. |

## Repeatable checks

Two Linux SQLite runs and two PostgreSQL runs each passed 217 parameterized cases. SQLite coverage was 93.80% of backend/app statements. Both PostgreSQL restore comparisons matched all 296 rows including binary content. Forty exports per run were compared with source timelines. The Python test client reported a deprecation warning. Chromium exercised sign-in, MFA, related cases, evidence and replay navigation. The production frontend built successfully with bundle and directive warnings. A fresh local launcher test verified database health, home page, generated L1 credentials, 40 rules and 20 scenarios.

- Run python run_demo.py --verify from the root. For PostgreSQL use scripts/restore-check.sh only on a fresh isolated cluster after the test database, application role and migration have been provisioned. Never point TS_TEST_DB at an existing database.
- Activate the environment. From backend run python benign_check.py with the path to Linux_2k.log_structured.csv. Verify the digest against [the recorded result](benign.json). The earlier four-action synthetic benchmark in benchmark.json is historical and excludes storage and APIs.
- On an isolated Linux host supply absolute OPENSEARCH_HOME and REDIS_SERVER paths to the extracted distribution and binary. Run bash scripts/live-lab.sh 25 4000 from the root. Only use an unmodified disposable local distribution. Search security is disabled for the loopback test. Separate native service logs and data remain in a temporary folder. The harness tests scroll cleanup, sends four concurrent HTTP clients and checks the final SQL and search counts. See [load results](load.json).
- With a local model installed, set OLLAMA_URL to http://127.0.0.1:11434 and OLLAMA_MODEL to qwen2.5:0.5b. Run python evaluate_model.py from backend. Inspect mode for fallback. A valid ID does not establish complete evidence selection.
- [Coverage](coverage.txt) · [Restore comparison](postgres.txt) · [Report checks](exports.txt) · [Earlier architecture and module status](../architecture.md)
