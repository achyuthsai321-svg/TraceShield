# Architecture and implementation status

```mermaid
flowchart TD
  Files[JSON, JSONL and CSV] --> API[FastAPI and RBAC]
  UI[React console] --> API
  API --> Raw[Original batch and digest]
  Raw --> V{Valid event?}
  V -->|No| Reject[Row review]
  V -->|Yes| E[UTC events]
  E --> Rules[40 rule predicates]
  Rules --> Link[Account and time correlation]
  Link --> Case[Case, timeline and risk]
  Case --> DB[(SQL records)]
  E --> DB
  DB --> Box[Optional outbox]
  Box --> Worker[Celery and Redis]
  Worker --> Index[OpenSearch]
  Case --> Brief[Redacted evidence]
  Brief --> AI[Optional Ollama draft]
  API --> Replay[Isolated virtual clock]
  Replay --> Grade[Server-side assessment]
```

## Storage and access

The SQLAlchemy records table uses a three-part key (scope, kind, key) with JSON metadata and optional binary content. Alembic revision 001 creates it. The lab stores original bytes and a digest in SQL. Each normalized event records a batch ID, input row and ingestion time. Case notes append to history. The API never overwrites an original batch. Database operators can change these rows. Independent immutable storage and cryptographic audit anchoring remain future work.

The deployment has one local workspace. Scope is system, demo, imports or replay per analyst. The server derives the replay scope from the authenticated user. The client selects demo or imports using X-Environment. Replay rows cannot be selected through that header. Sessions are opaque, stored by token digest, have an eight-hour lifetime and require X-CSRF on changes. Login accepts a JSON name and password with X-TraceShield set to 1. Get the CSRF value from login or /api/v1/auth/me. The API sets an HttpOnly cookie. Use X-TraceShield on every write. The read-only health probe is /health. Managers and admins can view /api/v1/metrics.

| Operation | L1 | L2 | Manager | Admin |
|---|---|---|---|---|
| List alerts and generate reports | Yes | Yes | Yes | Yes |
| Investigate, upload and escalate | Yes | Yes | Yes | No |
| Download entire raw batches | No | Yes | Yes | No |
| Approve another analyst's simulation and toggle rules | No | Yes | Yes | No |
| Manage users, audit view and add local indicators | No | No | No | Yes |

## Import contract

Send an object or array to POST /api/v1/events/ingest, or a multipart file field to /api/v1/events/import. The Imports environment accepts 1–5,000 rows per request and limits the entire request to 5,300,000 bytes. Use UTF-8. Canonical fields are event_id, timestamp with offset, source, user and action. Optional fields include status, source_ip, device_id, session_id, message_id, count, approved, unusual, new_device, external and confidence. Supply trusted precomputed flags and counts. No geolocation or behavioral baseline is inferred. Unknown fields stay in the raw batch. Never include secrets in any field.

Supported canonical sources include identity, email, windows, sysmon, entra, m365, wazuh, firewall, endpoint, dns and cloud. Additional adapters handle selected Entra sign-in fields, flat Windows and Sysmon exports, selected M365 operations and Wazuh Windows alerts. Wazuh requires agent, rule, id and timestamp. These are file adapters. A separate authenticated local JSONL reader supports polling. Native IDs must be unique across all feeds in a scope. Prefix colliding IDs before importing. Exact normalized repeats count as duplicates. Conflicting IDs go to row review.

## Detection and investigation

The engine orders events by UTC timestamp and ID. Five failures within ten minutes trigger TS-001. A following success in the window triggers TS-004. External forwarding within thirty minutes after an anomalous successful sign-in triggers TS-025. Three users failing from one IP within ten minutes trigger TS-023 with cross-account evidence. This special alert does not merge cases. The local exact-match IP, domain and SHA-256 feed accepts POST /api/v1/intel with ip and expires (Unix seconds). The next accepted import evaluates active entries. Approved records suppress behavioral alerts, while active indicator matches still apply.

Cases require the same normalized user and a maximum 60-minute span between alert timestamps. IP, device and session are context. Late arrivals cause a fresh evaluation of the current scope. Existing alerts remain in place and closed cases are retained. This favors a stable demonstration history. There is no retrospective correction of earlier alert evidence. Serialized transactions and full-scope scans limit throughput. The score adds the strongest confidence per category, weighted 15 identity, 10 device, 25 email, 20 data, 20 outbound and 10 intelligence. Severity boundaries are 25, 50 and 75. Rule severity is displayed independently.

## Remaining work against the v1 target

| Modules | Available | Remaining |
|---|---|---|
| M01 | Roles, sessions, TOTP enrollment, recovery codes and account disablement | Central identity and tenant administration |
| M02–03 | Indexer scroll, JSONL tail, raw batches, normalization, review | Managed collectors, richer redaction, source-specific IDs |
| M04–05 | 40 Python rules, toggles, dry runs, local indicator expiry | Rule authoring, provider cache |
| M06–08 | Shared entity leads, time windows, weighted score, technique hypotheses | Confidence calibration, validated ATT&CK coverage, SIEM conversion pipelines |
| M09–11 | Generated cases, timeline, attachment version chains, SQL mutation guards, notes, approvals | Manual cases, external retention-locked custody |
| M12–13 | Model-selected evidence and verified timelines, fallback, guided checks, simulated decisions | Free-form evidence Q&A, deeper retrieval, seven distinct playbooks |
| M14 | 20 short scenarios, virtual clock, server grading | Durable resume UI, richer distractors, human review of report quality |
| M15 | Incident PDF, CSV timeline, JSON and Markdown, assessment JSON | Shift and periodic reports, complete SOC metrics and multi-language PDF fonts |
| M16 | Health, metrics, audit, search retries and failure records | Grafana dashboards, retention jobs, resilient distributed ingestion |

Planned infrastructure work includes normalized relational tables, shadcn/ui adoption, reverse proxy TLS, automated restore drills, and deployment testing with Wazuh, search and Ollama. The Sigma, KQL and SPL examples assume custom normalized fields and have not been tested on vendor backends.
