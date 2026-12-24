# Analyst operating procedure

Use synthetic fixtures on a private machine. Record the environment, UTC time, analyst, case ID and source before investigating. Do not paste credentials into notes.

## 1. Triage the signal

| Alert priority | Initial response |
|---|---|
| Critical | Contact L2 immediately. In a finance case ask the finance owner to verify payment changes independently. |
| High | Investigate within the active shift. Escalate sensitive access, loss of monitoring or suspected unauthorized changes promptly. |
| Medium | Compare with a baseline, device inventory, change tickets and adjacent activity. |
| Low | Review in context and document any reason for closing. The current catalog starts at Medium. |

Rule severity describes one detection. Case risk adds the strongest confidence in each of six categories. The bands are Low 0–<25, Medium 25–<50, High 50–<75 and Critical 75–100. Scores are synthetic priorities. An alert about disabled monitoring still deserves prompt investigation at a case score of 30. Never interpret 90 points as a 90% probability.

## 2. Preserve and evaluate

1. Assign the case. Inspect signed-in identity, session, device and event times. Check whether a shared IP or reused identifier could be misleading.
2. Check Evidence for the batch hash. L2 or a manager can download the original batch. Record the batch ID, row, SHA-256, analyst, collection time, purpose and handover recipient separately. A batch may include unrelated records. Handle it as a whole under the same restrictions.
3. Compare Timeline with Event explorer. The timeline contains only linked evidence. Inspect other events before and after it, particularly the travel confirmation in INC-010. A source flag is an observation supplied by the fixture.
4. Separate facts from hypotheses in notes. List a benign explanation, independent corroboration and missing evidence. Verify with an approved channel outside a potentially compromised mailbox.
5. Review technique hypotheses in Detections. For example TS-006 is a forwarding hypothesis (T1114.003). A gap alone has no technique assignment. Do not infer attribution from an ID.

## 3. Decide and hand over

- **L1** records scope, supporting IDs, conflicting evidence and reason for escalation. Escalate unauthorized access, possible financial loss, sensitive disclosure, telemetry loss during suspicious activity, or unresolved high-impact doubt.
- **L2** independently checks the evidence and proposed response. A different L2 or manager can approve a simulation. No command affects an external system. Record the decision and follow-up owner.
- **Manager** reviews exceptions, outstanding impact and closure evidence. On closure the system resolves linked alerts and cancels pending simulations. Include resolution details and evidence gaps.
- **False positive review** requires a verified benign cause. Correctly detected policy activity may be a benign true positive. Track both separately in notes. For tuning, define the narrow exception, owner and expiry, add positive and negative fixtures and replay before changing the rule. Never use a shared IP as a blanket exception.

## 4. Reproduce locally

Choose Imports and upload one datasets/INC-*.json file in Event explorer. Use the identity in its case study to locate the generated case. Export from Reports and compare IDs with the timeline. JSON preserves structured data. CSV is a timeline. PDF uses WinAnsi and may substitute unknown characters. Keep JSON and the original batch for exact evidence.

From the project root in a second Windows PowerShell window, after startup, run the following for a local JSONL export.

~~~powershell
.\.venv\Scripts\python.exe backend\app\collector.py datasets\mixed.jsonl
~~~

This example deliberately includes a rejected record. Supply an authorized newline-terminated Wazuh or flat Sysmon JSONL file instead for local testing. Append --follow for polling every two seconds. Use a single reader per file. Log in at the prompt. Stop with Ctrl+C and restart after session expiry. Checkpoints in .collector advance only after the API accepts a batch. Review rejected rows in Imports. Rotation and truncation handling is best effort. This reader cannot guarantee lossless delivery during rotation. It does not install an agent.

For local intelligence use Administration in Imports. Add a synthetic IP, DNS name or SHA-256. The UI sets 24-hour expiry. Matching is exact and local. New accepted events trigger re-evaluation. TS-019 requires an unexpired entry at processing time and an event timestamp before expiry. No external provider receives data.
