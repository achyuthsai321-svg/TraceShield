# Validation record · 22 December 2026

Runs used Python 3.12.16 on Linux. SQLite tests used a fresh virtual environment. PostgreSQL 16.2 ran locally with the migration and a separate application role. The tests are parameterized, so the totals count individual cases. The same suite ran twice.

| Check | Result |
|---|---|
| SQLite / PostgreSQL | 118 passed on each |
| Python statement coverage | 96% across backend/app, 798 statements with 34 missed |
| Backup | PostgreSQL custom-format dump restored to a new database, all 180 test rows matched including binary data |
| Client | Clean npm ci, TypeScript and Vite build passed. Large bundle and use-client directive warnings remain |
| Browser | Headless Chromium login, case tabs, summary, rules, labs, playback, reports page and admin navigation. 14 screenshots and a captioned slideshow |
| Frontend npm audit | No reported vulnerabilities at check time. Scope limited to npm dependencies |
| Search and AI | Mock HTTP success and failure tests, including invalid model citations and five failed indexing attempts |
| Unverified | Windows host, Docker Compose, real Wazuh feeds, live model, Redis broker, OpenSearch deployment, production security and end-to-end throughput |

The test output includes deprecation warnings from the FastAPI test client and, in the shared environment, the AnyIO test plugin. Python coverage excludes the frontend, example scripts and deployment files.

## Reproduce

In a fresh virtual environment, from backend, run the following commands.

```bash
python -m pip install -r requirements.txt pytest pytest-cov
python -m pytest -q --cov=app
python benchmark.py
python benchmark.py --write > labeled.jsonl
```

By default the tests use a temporary SQLite database. Set TS_TEST_DB only to a fresh disposable PostgreSQL SQLAlchemy URL. Tests create and change data. From the project root, scripts/restore-check.sh uses PostgreSQL client tools and standard PG environment variables pointing at the same disposable database. The account running the backup check needs permission to create a separate restore database.

In frontend, run npm ci and npm run build. To regenerate screenshots, start a new synthetic-only lab on port 8000, install Playwright and Chromium, then run python scripts/screenshots.py from the root. This script uses local credentials. Inspect the images before sharing.

## Synthetic benchmark

The seeded generator creates 100,000 distinct identities with one event each. Four action families are evaluated against the generator's labels. It includes legitimate high-volume sends and malicious volumes below threshold. Observed counts were 8,532 true positives, 500 false positives, 468 missed positives and 90,500 true negatives. Precision was 94.46%, recall 94.80% and false-positive rate 0.55%. See benchmark.json for timings.

The generator and predicates share assumptions. These numbers describe a synthetic exercise only. The benchmark does not test correlation, all 25 predicates together on realistic activity, API throughput, queue processing, UI rendering or database load. It is unsuitable for estimating production accuracy. A separate labeled dataset and independent validation are required.
