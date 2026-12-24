# Release review · 0.2.0rc1

**Decision** · Suitable for a private synthetic lab. Production release is blocked. The review uses Linux and Python 3.12.16. Each row refers to the original ten-phase plan.

| Phase | Verified in this build | Remaining acceptance work |
|---|---|---|
| 1 Foundation | Local sign-in, role checks, SQLite and PostgreSQL migration. Startup checks local hashes without revealing passwords. | Native Windows execution, CI runner results, MFA and account recovery |
| 2 Pipeline | CSV, JSON, JSONL, deduplication, rejection and selected vendor adapters. Synthetic Wazuh tail with partial-line and checkpoint tests. | Real authorized feeds, rotation soak tests and sustained ingestion |
| 3 Detections | 40 predicates with match, suppression and disablement cases plus threshold checks | Independent benign corpora, target SIEM conversion, calibration |
| 4 Correlation | Time windows, user isolation, category caps, chronological evidence | Richer entity linking, retrospective changes and high-volume concurrency |
| 5 Investigation | Ten cases, 40 export content checks, role restrictions, evidence digests, approval separation and closure handling | Immutable custody, versioned evidence, independent analyst review |
| 6 Integrations | Local IP, domain and SHA-256 intelligence. Mocked search delivery and retry failure. | Live Wazuh, Redis, Celery and OpenSearch stack, vendor validation of technique mappings |
| 7 Assistant | Mocked model output, citation rejection, deterministic fallback | Real local model review and evaluation of generated claims |
| 8 Replay | 20 deterministic scenarios, access restrictions, grading and browser playback | Expert grading, persistence controls and learner study |
| 9 Validation | 200 parameterized tests on each database, 94% SQLite statement coverage across app, 228 restored records matched including blobs. Zero open test.db handles at cleanup under Linux. | Windows file-lock verification, Compose execution, workload and independent security testing |
| 10 Presentation | 14 Chromium screenshots, three-minute captioned slideshow, OpenAPI schema, investigation reports and startup scripts | Public release, independent installation review and release signing |

## Reproduction

- From a fresh extraction run python run_demo.py --verify with Python 3.12 and Node 24. The command installs the test environment, checks coverage, validates case exports and builds the client. Run it separately from the server. Deprecation and build warnings are documented in the logs.
- From backend, run python benchmark.py with the project environment activated. The deterministic run tested 100,000 synthetic events for send, forward, download and share. Precision was 94.46% and recall 94.80%. There were 500 false positives and 468 misses. The benchmark excludes persistence, queueing, HTTP, and the other rules. It cannot estimate real-world detection accuracy or platform throughput.
- PostgreSQL testing used an isolated throwaway cluster, infrastructure/init.sh, Alembic upgrade head and scripts/restore-check.sh. That script requires a fresh disposable database and cluster-level backup and creation rights. Never point TS_TEST_DB at an existing installation.
- Python requirements with resolved dependencies and the npm lock were checked using pip-audit and npm audit. The scans reported no known advisories on the final dependency sets. This does not cover the OS, container images, code review or unknown vulnerabilities.
- The old temporary SQLite cleanup error was reproduced as an open file descriptor. The revised test module disposes connections before deletion. The FastAPI lifespan also disposes its engine on shutdown. The Windows CI job checks for WinError 32 in captured output.
- The old project was never opened with the new build. Native Windows access and the user's original credentials are unavailable here. No in-place migration is certified.

See [coverage](coverage.txt), [PostgreSQL recovery](postgres.txt), [exports](exports.txt), [benchmark](benchmark.json) and the [module inventory](../architecture.md).

Known non-failing warnings include the FastAPI test client's deprecated httpx transport, a large frontend bundle and ignored module directives during bundling. The isolated verification environment reported one pytest warning. The shared environment also reported a pytest plugin deprecation.
