# TraceShield

**Identity and business email compromise investigations · Local SOC lab · v1.0.0rc1 · private lab preview**

TraceShield helps an analyst reconstruct what happened to a mailbox, decide which alerts belong together, preserve supporting records and explain an escalation. A finance team might first notice unusual payment instructions. Here, an analyst can check whether sign-in failures, new device activity, forwarding and bulk messages support an account compromise hypothesis.

![TraceShield overview with synthetic cases](docs/screenshots/overview.png)

## Submission build

[Five-minute demonstration and MFA setup](docs/submission.md) · [Validation and open release gates](docs/validation/README.md)

This release candidate adds authenticator sign-in, single-use recovery codes, cross-case leads, append-only SQL evidence controls, versioned attachments and a Wazuh Indexer reader. Start in a fresh directory. Keep the older installation and its private configuration intact. The screenshots and guided slideshow show the earlier dashboard layout.

## Start on Windows 11, WSL2 or Linux

Use Python 3.12 and Node.js 24 with npm. Extract the entire archive and open a terminal in TraceShield. The initial installation needs internet access for dependencies. No paid API, cloud tenant or AI model is required.

**Windows shortcut** — Extract to a new folder. Stop any old server with Ctrl+C. Run verify.cmd first and look for Local verification passed. Then run start.cmd. On first use open the newly generated .env in VS Code. Use lowercase L followed by digit 1 and only the value to the right of TS_L1_PASSWORD=. Never commit this file.

Keep the previous installation and its matching .env and database together. If a password mismatch is reported, use the original password or restore the matching credentials from your own backup. Avoid deleting databases or copying old virtual environments. A fresh extraction uses a separate database. Changing the local password file does not modify existing accounts.

**Windows PowerShell**

```powershell
py -3.12 run_demo.py
```

**Linux or WSL2**

```bash
python3.12 run_demo.py
```

The launcher creates a virtual environment, installs dependencies, builds the React application, generates random local credentials and starts FastAPI on [127.0.0.1:8000](http://127.0.0.1:8000). Use **l1** and the value of **TS_L1_PASSWORD** in the hidden file **.env** in the project root. Use l2 for approval, manager for oversight and admin for account management. Keep this file private. The server hashes passwords at initial database creation. Editing the file later does not rotate stored passwords.

Stop with Ctrl+C. After installation, restart directly with `.venv\Scripts\python.exe setup.py --local` on Windows or `.venv/bin/python setup.py --local` on Linux. Data persists in backend/traceshield.db. Avoid running different profiles simultaneously on port 8000.

## First five minutes

1. In **Overview**, inspect the first finance case. Expand evidence in Timeline. Compare **Relationships**, **Evidence** and **Detections**.
2. Assign it to yourself, record facts separately from assumptions and request a simulated response. Sign in as l2 to approve. Export the case from Reports.
3. Open **Replay lab** and start LAB-011. Select evidence as it arrives. Finish the timeline, submit findings and download the assessment. The six scoring components are visible after submission.
4. Select **Imports** and open **Event explorer**. Import datasets/finance.json twice. The repeated import should register 11 duplicates and create no extra incidents. Try endpoint.csv and mixed.jsonl, which includes one intentionally invalid row.
5. Follow the [investigation guide](docs/investigations.md) or compare the [sample PDF](docs/sample-reports/finance.pdf).

![Investigation console](docs/screenshots/case.png)

## Investigation findings

| Case | Finding | Decision |
|---|---|---|
| [INC-001](docs/cases/INC-001.md) | Five failures, suspicious success, forwarding, 125 sends and 70 downloads. Risk 90. | Escalate to L2 and verify financial impact separately. |
| [INC-002](docs/cases/INC-002.md) | A new device coincided with an unusual sign-in. Risk 25. | Check enrollment and MFA before declaring compromise. |
| [INC-003](docs/cases/INC-003.md) | Process and protected file anomalies preceded disabled monitoring. Risk 30. | Prioritize independent endpoint review despite the Medium score. |

Explore [all ten cases](docs/cases), [analyst procedures](docs/operations.md) and the [ten-phase release review](docs/validation/README.md). The 40-rule catalog and 20 scenarios are training material. Run backend/validate_cases.py with the project interpreter to verify all four formats for each case. The three-minute video is a guided slideshow made from actual local screens.

## Docker profiles

With Python and Docker Compose installed, run `python setup.py --docker` for PostgreSQL and the application in a single command. Use `py -3.12` in place of `python` as needed. This profile builds the UI inside Docker. The local SQLite and Docker PostgreSQL databases are separate.

For the experimental search profile, first generate credentials with `python setup.py`, then run the following from the repository root.

```bash
docker compose -f docker-compose.yml -f docker-compose.full.yml up --build
```

This adds Redis, a Celery worker with a periodic outbox task, and an isolated OpenSearch node. It indexes newly ingested normalized records only. The screen still queries SQL. The model service is opt-in through `--profile ai` before `up`. Install an instruction model in the Ollama container, set OLLAMA_MODEL in .env to the installed model name and recreate the API container. If no model is set, the summary is a deterministic outline. Model calls send a limited projection of event times, action labels, status, flags, counts and opaque references. The model selects evidence IDs. TraceShield renders facts from the stored events. Verify completeness against the timeline.

Both Compose definitions are supplied for local evaluation. The full containers were not executed during preparation. Search security is disabled on a private Docker network. Keep this deployment isolated. Do not expose any service to a public network or feed it sensitive records.

## Engineering

The React and TypeScript dashboard uses TanStack Query, Tailwind CSS, ECharts, React Flow and WebSocket notifications. Python uses FastAPI, Pydantic, SQLAlchemy, Alembic, Argon2id and pypdf. The optional worker uses Celery and Redis. The UI and API share one origin. Development mode uses npm run dev from frontend with the API running on 8000.

- [Architecture, data contract and limitations](docs/architecture.md)
- [API schema](docs/openapi.json) and [rule catalog](detection-rules/catalog.json)
- [Test and benchmark record](docs/validation/README.md)
- [Security boundaries](SECURITY.md) and [contribution guide](CONTRIBUTING.md)
- [Application screenshots](docs/screenshots) and [walkthrough video](docs/TraceShield.mp4)

Apache-2.0 license. This is a single-workspace training application. Production readiness, real-world detection performance and a clean security assessment remain open.
