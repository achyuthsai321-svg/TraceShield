# Investigation field guide

Use the Demo environment for a complete case with notes. In Replay lab, select evidence checkboxes before submitting. The time displayed is the event time in UTC. A lab advances by one event every three seconds. Step advances once and pauses. Replay sessions belong to the signed-in analyst. The answer key stays server-side during playback. Anyone with source access can inspect the evaluator, so the simulator is for practice.

| Lab | Investigation path | Evidence still needed |
|---|---|---|
| 001 | Compare both sign-ins and note the change in source and device flags. | Owner confirmation and VPN history |
| 002 | Link the message marker to the mailbox rule, keeping receipt separate from execution. | Headers, message trace and rule definition |
| 003 | Compare the location flag with the independent travel record. | Authenticity of that record and travel dates |
| 004 | Inspect the new-device flag, then check whether the device identifier changed. | Enrollment inventory |
| 005 | Determine whether forwarding was external and preserve the change event. | Destination ownership and delegation policy |
| 006 | Identify the account behind application consent and verify the grant time. | Requested scopes and consent ticket |
| 007 | Compare document access with the subsequent download count. | File sensitivity and synchronization history |
| 008 | Build a sequence of grant and administrative events. | Change approval and previous roles |
| 009 | Interpret the gap count as minutes. Distinguish an offline host from loss of monitoring. | Last heartbeat, power and maintenance records |
| 010 | List every distinct failed identity. Shared IPs can represent a gateway. | Gateway inventory and successful follow-up logins |
| 011 | Connect failed attempts, a successful login, mail settings, sending and downloads. | Mail trace, original messages, payment approvals and identity confirmation |
| 012 | Determine whether sharing followed document access and downloads. | Recipient authorization and business purpose |
| 013 | Match identity and session context across the different sources. | Session issuance and privilege history |
| 014 | Compare sign-in, grant, consent and sharing evidence. | Consent scope, application owner and affected files |
| 015 | Split the chronology by identity before using any confirmation as an explanation. | Independent verification for each user |

## Reproduce the finance investigation

1. Sign in as l1. On Overview open the highest-scoring incident. Inspect the five failures and successful login. Check the inbox rule, external forwarding, send count and downloads.
2. In Detections compare TS-004 and TS-025 with their evidence IDs. Identity contributes 15, device 10, email 25, outbound 20 and data 20. The 90 points are a prioritization heuristic. A repeated mail rule cannot contribute another 25.
3. In Evidence verify the batch digest. Attach a synthetic supporting file if desired. Record a fact such as “125 messages recorded” and a separate hypothesis such as “Possible fraudulent payment request.” The logs alone cannot prove a financial loss.
4. Assign and escalate. Request containment, sign out and sign in as l2. Open the same incident and approve the simulation. Nothing is sent to external systems.
5. Generate and download a PDF in Reports. Close only after entering a disposition. Compare with the illustrative files in sample-reports.
