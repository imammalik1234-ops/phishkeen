# Pairing lifecycle reliability remediation

15 December 2026. Current implementation supersedes the pairing instructions at
checkpoint `006edb9`. Batch 3 remains on hold pending the owner's manual acceptance.

## Actual failure and existing-installation reproduction

The requested record `diag_0643a80b-9ea2-4266-ac93-cde30e32212c` exists as
`PAIR_FORM_UNAUTHORIZED`, created at `2026-12-15T00:10:36.981941Z`.
[Runtime inspection](pairing-lifecycle-runtime-before.json) confirmed both running
containers used image `43b69aeec48e`; application/security/ingress source hashes
matched checkpoint `006edb9`. This was not an out-of-date deployment.

The persisted code was generated at application startup around 19:03 UTC, more
than five hours before the rejection. Its authority expired after ten minutes,
but the CLI simply read the old file and displayed its contents without checking
expiry or asking the running application. There was no regeneration operation
apart from restart. The previous correction left this lifecycle defect in place.

The historical category does not distinguish expiry, mismatch, consumption or
throttling, so the owner's exact submitted request cannot be reconstructed from
that record alone. The code was necessarily expired at that time. To establish
the demonstrated cause, [native Chrome reproduction](pairing-owner-workflow-reproduced.json)
used the existing installation `1533bb755001` without restarting: repeated normal
CLI calls returned the same expired code, and submitting it with a valid current
form produced `401 UNAUTHORIZED` despite correct browser-origin/CSRF metadata.

## Complete authority lifecycle

| Event | Behavior |
|---|---|
| Application startup | New authority/epoch; no code issued; obsolete credential file removed |
| Explicit pair-code call | Live authority issues a fresh one-use, ten-minute code |
| Repeated retrieval | Reuses a valid unused code with at least two minutes remaining; expiry is unchanged |
| Expired, consumed or nearly expired code | Operator retrieval issues a new code without restarting or revoking existing sessions |
| Successful pairing | Atomically consumes code/bootstrap and creates the browser session |
| Expiry | Code becomes unusable; browser receives a specific recovery message |
| Five rejected attempts/minute | Both pairing and code retrieval honor the throttle; issuance cannot bypass it |
| Full session capacity | Refusal occurs before consuming a code/nonce |
| Restart | All old codes, bootstraps and sessions become invalid; next explicit retrieval issues a new code |
| Already connected browser opens `/pair` | Redirects to the authenticated dashboard |

The application is the sole source of credential validity. A private AF_UNIX
operator channel inside the existing state volume supports only `code` and
credential-free `status`. It checks the peer UID, private permissions, bounded
frames, strict version/fields, finite I/O and concurrent connections. It exposes
no browser endpoint and accepts no paths or arbitrary commands. The host CLI
uses its existing Docker capability to run a finite application-UID client.
No container receives Docker API access or a new persistent mount.

The CLI verifies the running immutable image, process continuity, response schema,
epoch and remaining lifetime before printing anything. Unavailable, changed,
expired/malformed or throttled authority replies yield no credential. Disk
snapshots are never a fallback. Credentials remain in live memory and on the
explicit operator terminal; reports/logs contain no code or token values.

Pairing diagnostics now identify the rejection category, such as
`PAIR_FORM_CODE_EXPIRED`, `PAIR_FORM_CODE_CONSUMED`, `PAIR_FORM_CODE_MISMATCH`,
`PAIR_FORM_RATE_LIMITED`, or bootstrap/token failures. Browser messages explain
the matching recovery action. Host/Origin/Fetch Metadata, token-cookie binding,
one-use consumption, fixed deadlines, HttpOnly/host-only/SameSite Strict cookies
and session revocation remain enforced. Non-ASCII pastes produce controlled
authentication failures rather than type errors. Duplicate form submissions
are suppressed while the first request is pending.

## Verification

[Aggregate regression](pairing-lifecycle-regression.json): **277 tests passed**,
with no source syntax or dependency-lock mismatches. Application tests increased
to 44, covering actual private Unix transport, issuance/expiry/consumption,
regeneration, throttling, session capacity, unknown/expired/restarted nonces,
CLI stale-file refusal, restart races, malformed replies, recovery messages and
already-connected redirects. The other suites remain 13 architecture, 12 research,
73 contracts, 44 input, 74 parser and 17 runtime tests.

The [existing-installation native Chrome lifecycle run](pairing-lifecycle-windows.json)
**passed all 18 checks in 652.066 seconds** on corrected image
`sha256:bc5d61a347c0c424ddaed248523f307e296f1a92ed242194c198a96e2e8f5153`.
It waited the actual production
ten-minute lifetime without clock changes, shortened limits or code-regenerating
calls during the wait. It then verified renewal and dashboard access without a
restart, consumed-code recovery, multiple tabs/independent contexts, restart
revocation and subsequent successful login. Domain-table counts and SHA-256
digests remained identical, including 28 investigations, 30 runs and 23 snapshots;
authentication diagnostics are excluded from that
comparison because the intentional rejection tests add records. Inspect
`all_passed` in that artifact for the recorded result.

[Effective runtime verification](pairing-lifecycle-runtime-verified.json) confirmed
both running images and current source hashes, application UID 10001, state mode
0700, operator socket mode 0600, absence of the obsolete code file and ingress
exclusion from private state. [Diagnostic verification](pairing-lifecycle-rejections.json)
matched each new browser failure to its exact durable reason after restart and
confirmed preservation of the owner's original diagnostic record. The final
native dashboard screenshot was inspected locally.

Historical evidence and research data remain intact. The browser run uses the
same installation and state volume, creates no investigations, and keeps secrets
only in process memory. Screenshots remain ignored under `.runtime/`.

## Exact manual login

The application can remain running for hours before login; code validity starts
when the operator requests it, rather than when the application started.

1. Open or reload `http://127.0.0.1:18766/pair`.
2. From a WSL terminal in the repository, run:

   ```sh
   .venv/app/bin/python -B tools/phishkeen.py pair-code
   ```

3. Copy only the code from the latest output into the form and select Connect
   browser. Expiry metadata is printed separately; do not paste that text.
4. If the code expired/was used, rerun the command. If the page expired or the app
   restarted, reload it first. If rate limited, wait one minute before retrying.
   Normal renewal needs no application restart and does not remove investigations.

For PowerShell in the repository, the equivalent command is:

```powershell
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B tools/phishkeen.py pair-code
```

Do not copy the resulting credential into this report, Git, screenshots or logs.
