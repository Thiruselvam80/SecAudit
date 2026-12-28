# Security assessment

## Scope and verdict

Local training and single-operator configuration monitoring. This review covers the source and automated functional tests. It is not an independent penetration test or a compliance certification. Use a separate protected trust store and independently controlled deployment process before relying on the result for production.

| Exposure | Current control | Residual risk and next action |
| --- | --- | --- |
| Baseline replacement | HMAC-SHA-256 over scope, version, time, actor label and metadata. The approval digest must still match a fresh collection. | The random key and database share a host. An account able to read the key and write state can forge data. Deletion or rollback of complete versions is possible. Restrict state access and keep independent backups and version records. |
| Unauthorized access | Random startup bearer token, loopback binding by default, host validation, no cross-origin API access, no client-supplied file paths. | One operator has full review and approval rights. No individual identities, MFA, TLS or role separation. Keep tokens out of logs. The optional automatic browser launch passes a fragment locally and clears it from the displayed URL. |
| Inconsistent snapshots | File identity and metadata checked before and after hashing. Links and Windows reparse points are excluded. File errors prevent a clean result. | Concurrent directory replacement and adversarial races remain possible. Read from a trusted snapshot where atomicity matters. No kernel-level monitoring. |
| Policy blind spots | Checks explicit directives in files named sshd_config, simple firewall.json allowlists and POSIX world-write permission. | No SSH include expansion, default resolution, effective Match evaluation, live firewall, registry or Windows ACL inspection. Explicit conditional settings can produce false positives. Confirm effective settings separately. |
| Access drift | Mode comparison plus UID and GID on POSIX. Timestamps and byte sizes are recorded. | Windows mode checks provide limited read-only information. Timestamp-only changes are recorded, without a finding. Only regular files are baselined. Empty subdirectories have no individual records. |
| History exposure | SQLite persists metadata, SHA-256 values, scan results and review events. Reports use authenticated endpoints. | Logs and reviews are mutable by anyone with database access. Reports expose paths and host information. Protect exports, monitor disk usage and implement retention and off-host logging for longer use. |
| Missed changes | Periodic and on-demand scans, explicit incomplete status for access errors. | Changes between scans can go unseen. Closing the service stops scheduling. Check the audit log for failed attempts. A reviewed finding can recur on every scan. |
| CI trust | Pull requests use the base checkout for the checker and approved manifest. Read-only repository permissions, no persisted checkout credentials. | Repository maintainers must protect workflows, trusted revisions and merge rules. Push checks alone cannot defend against coordinated edits. Pin dependencies and actions to reviewed immutable revisions for deployment. |

### Policy contract

SSH checks flag explicit non-no values for PermitRootLogin and, when key_only is enabled, PasswordAuthentication. Explicit legacy Protocol settings are flagged. A missing directive does not assert the server's effective default. The JSON firewall example expects an inbound array of objects with exactly protocol and port, allowing only lowercase tcp and an integer on the configured list. Dedicated policy input is capped at 1 MiB. The entire file is still hashed.

For a real alert, preserve the report, compare the affected file against an independently approved source, investigate the change history, then restore or approve through the authorized process. Re-scan to confirm. A mismatch alone does not establish intent.

### References

- [OpenSSH server configuration manual](https://man.openbsd.org/sshd_config)
- [Python HMAC documentation](https://docs.python.org/3/library/hmac.html)
- [GitHub Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)
