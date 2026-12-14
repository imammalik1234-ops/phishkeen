# Browser pairing defect correction

Verified 15 December 2026, Asia/Singapore. Scope: Batch 2 pairing and its
diagnostics/regressions. Batch 3 has not started.

## Runtime investigation and reproduced cause

The running application used image
`sha256:ea3172d3c64ae8cc1d7ff0c0c24962f50c0e670e01e78b79ce03e39d4f550cc5`.
Application and ingress were available. The two owner-provided diagnostic IDs
were absent from the actual SQLite diagnostics table: earlier CSRF responses
generated IDs without persisting a record. Their original request details cannot
be reconstructed. No credential or request-value logging was enabled to recover them.

Headed native Windows Chrome 158.0.8127.109 reproduced a deterministic defect with
a fresh valid pairing code:

1. Open the application in a fresh incognito context; it redirects to `/pair`.
2. Open `/pair` in another tab in that same browser context.
3. The second GET replaces the shared `pk_bootstrap` cookie and produces a new
   token. The first page still holds the token for the previous cookie.
4. Submit the valid code from the first page with Enter: `403 CSRF_FAILED`.
5. Submit the exact same code from the second page: `200`, then authenticated
   dashboard and `/session` access succeed.

[Original-image reproduction](pairing-defect-reproduced.json) records these
checks. The failing browser request had the correct Origin, `Sec-Fetch-Site:
same-origin`, a bootstrap cookie, and matching body/header CSRF tokens. The
displayed token and current shared cookie belonged to different bootstraps.
An expired code in an otherwise valid single-page flow separately returned the
expected `401 UNAUTHORIZED`; expiry was not the reproduced CSRF cause.

Ingress forwards the Origin, Cookie, X-CSRF-Token and Fetch Metadata fields.
New tests send actual HTTP through the ingress to a synthetic Unix-socket
capture upstream and verify those fields, exact request bytes, and two separate
Set-Cookie response fields. Forwarded headers and duplicate Host fields remain
rejected. This forwarding test is not a container-isolation claim.

## Correction and security properties

`Sessions.bootstrap(existing)` reuses an existing nonce only when this application
process issued it and it is still valid. `GET /pair` supplies the browser's current
bootstrap cookie. Another pairing tab, unauthenticated redirect or reload therefore
does not invalidate an already displayed form.

Reuse does not extend the original five-minute deadline. Unknown/client-selected,
expired, consumed and pre-restart nonces are rejected. Pairing still requires the
matching cookie/HMAC token, valid one-use ten-minute code, exact Origin/Host and
allowed Fetch Metadata. Cookies remain host-only, HttpOnly and SameSite Strict.
Session/CSRF authority and the pairing code rotate on application restart.

New pairing errors persist `PAIR_FORM_*` or `PAIR_GUARD_*` categories. Repeated
denials share one durable category record per minute to bound unauthenticated
writes. Only ID, category and time are stored; code, nonce, token, cookie and header
values are excluded. [Runtime lookup](pairing-runtime-diagnostics.json) verified
that the new native-browser error IDs still resolve correctly after restart.

## Actual browser acceptance

[Final corrected-image acceptance](pairing-windows-final.json) passed on image
`sha256:43b69aeec48ede3b4ea9502b361d00b4ae5c59b44cede6086740dc345fabf53f`
using headed Windows Chrome with its sandbox enabled:

- A live unused code and bootstrap from before restart were rejected afterward.
- Two tabs, an unauthenticated dashboard redirect, and reload kept the first
  form valid. Enter submission paired successfully and opened the dashboard.
- Actual `/session` access returned 200; JavaScript could not read the session cookie.
- Restart invalidated the old authenticated browser session.
- A new Chrome process with a fresh incognito context paired using the button
  and opened the authenticated dashboard after restart.

Dashboard screenshots remain ignored under `.runtime/pairing-windows-final-first.png`
and `.runtime/pairing-windows-final-fresh.png`. The earlier
[acceptance run](pairing-windows-acceptance.json) also passed the browser/session
checks. The final driver brings each dashboard tab to the foreground and waits
for browser painting before capture. The final screenshots were inspected locally;
both contain the same rendered dashboard bytes (SHA-256
`1fd7230bbd12f81395e3d9c916755a51a56b6516f8e40d33ab0ebefe4cbd1da7`).
Successful pairing was established by POST status, the rendered dashboard heading
and actual authenticated session access, rather than component-test results alone.
The driver does not depend on response-body availability during the successful
pairing handler's immediate navigation.

The [aggregate regression](pairing-regression-checks.json) passed all **258 tests**:
13 historical architecture, 12 research, 25 application, 73 contracts, 44 input,
74 parser and 17 runtime tests. Source syntax and exact dependency checks passed.
Four new HTTP tests cover tab/redirect/reload behavior, nonce expiry/restart,
cookie/token/origin/fetch rejection and durable bounded diagnostics; two new
runtime tests cover real ingress forwarding and rejection behavior.

## Reproduce and manually accept

With the Windows browser environment installed, run from repository PowerShell:

```powershell
.venv/windows-browser/Scripts/python.exe -B tools/qualify_pairing_windows.py --report reports/batch2/my-pairing-acceptance.json
```

This uses only the local development installation, retains its state, restarts it
and consumes test codes. It stores redacted categories/booleans and local dashboard
screenshots, with no browser storage export, HAR or credential trace.

After qualification, restart the installation for manual acceptance. From WSL in
the repository:

```sh
.venv/app/bin/python -B tools/phishkeen.py stop
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
```

Open `http://127.0.0.1:18766/pair` and enter the newly retrieved code privately.
Previously exposed/pre-restart codes are invalid. A code expires after ten minutes;
an old pairing form expires after five minutes. Reload after expiry or restart.
Saved investigations are preserved by these restart operations.
