# Security model

## In place

| Area | How |
|---|---|
| First owner | Needs a token shown only on the backend console |
| Passwords | Argon2id, 12 characters minimum |
| Sessions | Random 256-bit token, stored hashed. HttpOnly, SameSite=Strict, Secure under TLS. Idle and absolute limits. |
| Guessing | 5 attempts per account and address in 5 minutes, 30 per address |
| Cross-site requests | Required custom header, origin check, no CORS |
| DNS rebinding | Unknown host names are rejected |
| Page injection | Content Security Policy allows only the dashboard's own scripts, by hash |
| Device identity | P-256 key generated on the device. One-time enrollment code. |
| Agent requests | Signed over method, path, time, nonce and body. Replays rejected. |
| Transport | Loopback only, unless TLS is configured. Agents pin the certificate. |
| Critical actions | Revoke and delete ask for the password again |
| Audit | HMAC chain with a key kept outside the database, written in the same transaction as the action |
| Input | Strict schemas, unknown fields rejected, 512 KB body limit |

## Known limits

- **The database is not encrypted.** Turn on BitLocker or device encryption. File permissions
  protect the data folder on Linux. On Windows it relies on your user profile's permissions.
- **The audit log detects tampering. It cannot prevent it.** Someone who can read `server.key` can
  forge entries, and someone who can write the database can restore an older copy of it.
- **A device can lie.** The signature proves which device sent a reading, not that it is true. An
  administrator-level attacker on that device controls what it reports.
- **The Windows device key uses DPAPI, not a TPM.** Malware running as you could use it.
- **Change history has blind spots.** A change made and undone between two reports is not seen. The
  first report, and the first one after switching the agent to or from administrator, only set a
  starting point.
- **Masking of secrets in commands is a best effort.** It covers names such as `password`, `token`
  and `api-key`, not a bare secret without a name.
- **Rate limits reset** when the backend restarts.
- **No second factor** for the dashboard yet.
- **No signed updates** yet. Install only from a source you trust.
- **Viewer role** is enforced by the API, but there is no screen to add viewers.

## Never collected

Process command lines, fingerprint or face data, passwords from other apps, message or web content, keystrokes. Encrypted
traffic is not decrypted.

Remote addresses are kept only in the newest connection snapshot, so there is no browsing history.
