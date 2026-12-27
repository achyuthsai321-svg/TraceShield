# TraceShield 1.0.0rc1 · submission guide

## Demonstrate the project in five minutes

1. Start a fresh lab with Python 3.12 and Node 24. Sign in as l1 with the newly generated local password. Open the finance case. Explain how five failures, a successful sign-in and a forwarding change fit together. Do not claim a financial loss.
2. In Relationships check the shared identifiers. Cases stay separate. A shared IP alone never generates a lead. The analyst must evaluate shared devices and sessions, including possible identifier reuse.
3. Under Evidence upload a synthetic note, add a second version and compare the two downloads. The prior hash remains in the new metadata. The history records actor and time.
4. Show the automated summary, then verify the source events. The model is optional. Request a simulated response and obtain separate L2 approval. Export JSON and compare timeline IDs.
5. Start LAB-011 in Replay. Pause and step before submitting. Discuss why a known travel event or maintenance window can change an assessment.

## MFA and recovery

Run setup.py before starting a new installation. It creates TS_MFA_KEY in the private .env on first use. Protect .env separately from the database. Back up the matching pair before upgrades. Loss of the key prevents normal verification of enrolled accounts. The local password checker examines the initial seed password and may report a mismatch after legitimate password recovery.

Under Account security confirm your password, enter the manual key in a TOTP app (six digits, 30 seconds), confirm a code within ten minutes and store the six one-time codes offline. The account now requires an authenticator code. Wait for a new code after enrollment. Keep the device clock synchronized. Enrollment invalidates other sessions.

At sign-in open Recover my account. A recovery code resets a forgotten password and leaves MFA enabled. Lost-device reset also requires the current password and clears enrollment and all backup codes. Re-enroll immediately. Recovery invalidates existing sessions. Users without a saved code have no self-service recovery. No account can bypass this requirement through a default password.

## Collect an authorized lab feed

Use the separate Imports environment. For continuous local tailing follow [the operating guide](operations.md). Supply the actual authorized alerts.json path in place of the sample file. Grant read-only access. The reader checkpoints complete lines and retries transient transport interruptions. Stop and sign in again after session expiry. A lost acknowledgement can duplicate raw batches, while event IDs prevent duplicate normalized events. A rename with unread bytes or a truncation during a read can lose data. Retain source files and replay an overlapping interval to reconcile.

For bounded snapshots run these commands in a second PowerShell from the repository root, replacing the example host, certificate and time range with your own authorized lab values.

~~~powershell
$env:WAZUH_INDEXER = "https://indexer.example.org:9200"
$env:WAZUH_CA = "C:\lab\root-ca.pem"
.\.venv\Scripts\python.exe backend\app\wazuh.py 2026-12-24T09:00:00Z 2026-12-24T10:00:00Z
~~~

The client prompts for read-only index credentials and a local analyst account. It uses CA verification, paginates wazuh-alerts-* and releases the scroll. Each import is limited to 200 hits per page and the API request size limit. Use one manager namespace per lab. Confirm accepted, rejected and duplicate counts against the source. Retain a redacted copy of the workload totals. No manager credentials or customer logs are included.

## Release gates

- Repeat the import against an authorized Wazuh manager and its indexer. Reconcile a full shift, a rollover and an interruption with source IDs. Record any missed or rejected rows and latency.
- Hold a longer ingestion soak with a representative mix of alerts, interactive dashboard reads and backpressure. The current load tests are short synthetic bursts with four HTTP clients. Writes remain serialized and earlier records are rescanned.
- Validate each rule against independently labeled normal and incident activity. The Linux session check only covers normal-looking session openings.
- Provision independently administered retention-locked storage before using real evidence. SQL triggers protect normal writes. A privileged operator can change the schema, replace SQLite or rewrite backups.
- Arrange independent security review of authorization, session recovery, file handling, model boundaries, evidence custody and deployment configuration. Resolve and retest findings. Enable TLS, central identity and consistent retention before considering any enterprise deployment.
- Confirm Windows and Linux checks for this exact commit, repeat the Compose deployment on a clean machine and sign off the above evidence before tagging stable v1.0.0.
