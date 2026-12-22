# Security policy

This preview is intended for synthetic local training only. Keep the service bound to loopback. Use freshly generated credentials. Exclude .env, local databases, exports and private logs from source control. If a public repository is created, enable private vulnerability reporting there before accepting disclosures. Never include real credentials or incident material in a public issue.

## Boundaries and risks

- Raw uploads and attachments are stored unencrypted. The dashboard uses an allowlist of normalized fields. Identifiers and actions may still contain sensitive text. Treat imported files as untrusted, even after a hash check. The lab neither scans nor executes them.
- A hash checks bytes against the stored digest. A database administrator could modify both. Audits are append-only through the application, without external tamper protection. Report access allows administrators to view exported case information.
- The demo uses local HTTP and same-origin requests. HTTP-only session cookies use SameSite Strict. Set HTTPS=1 only behind a working HTTPS terminator. Enforce trusted hostnames, TLS, stronger rate controls and identity management before considering remote access.
- The model receives a limited projection. Referenced IDs are validated, while the accuracy of generated prose requires review. No live response tools are provided. The simulated approval requires a different L2 or manager account.
- One scope is shared by all analysts in the same lab. A privileged analyst downloading a raw batch sees all events in that file. Data remains until the operator removes it. Never mix organizations on this instance.
- Restrict access to backups. Test restoration in an isolated database. Run dependency and image scans on each release. No independent security assessment or zero-vulnerability guarantee is provided.
