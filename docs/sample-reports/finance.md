# TraceShield / INC-SAMPLE

demo | finance.user@example.org

Possible identity compromise

Critical / 90.0 points / Escalated

Owner l1



Detections

TS-001 Repeated failed authentication / EVT-00102, EVT-00103, EVT-00104, EVT-00105, EVT-00106

TS-002 Unusual sign-in location / EVT-00107

TS-003 Unrecognized device login / EVT-00107

TS-004 Login after failures / EVT-00102, EVT-00103, EVT-00104, EVT-00105, EVT-00106, EVT-00107

TS-007 Suspicious inbox rule / EVT-00108

TS-025 Possible identity compromise / EVT-00107, EVT-00109

TS-006 External mailbox forwarding / EVT-00109

TS-008 Abnormal email sending / EVT-00110

TS-013 Bulk file download / EVT-00111



Evidence (UTC)

2026-12-22T09:00:00Z EVT-00101 finance.user@example.org login success

2026-12-22T09:01:00Z EVT-00102 finance.user@example.org login failure

2026-12-22T09:02:00Z EVT-00103 finance.user@example.org login failure

2026-12-22T09:03:00Z EVT-00104 finance.user@example.org login failure

2026-12-22T09:04:00Z EVT-00105 finance.user@example.org login failure

2026-12-22T09:05:00Z EVT-00106 finance.user@example.org login failure

2026-12-22T09:06:00Z EVT-00107 finance.user@example.org login success

2026-12-22T09:07:00Z EVT-00108 finance.user@example.org inbox_rule success

2026-12-22T09:08:00Z EVT-00109 finance.user@example.org forward success

2026-12-22T09:09:00Z EVT-00110 finance.user@example.org send success

2026-12-22T09:10:00Z EVT-00111 finance.user@example.org download success



Analyst activity

2026-12-22T09:15:00Z l1 Escalation Verify forwarding with the mailbox owner using an independent channel. No live action was taken.