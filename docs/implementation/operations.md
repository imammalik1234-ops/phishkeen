# Local operation

The supported development and qualification target is Linux x86-64 under
Ubuntu on WSL, Python 3.13 or 3.14, and a rootless Docker context named
`rootless`. Docker Desktop, remote hosting, multi-user deployment and native
Windows execution are not qualified.

## Build and start

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
docker --context rootless info
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
```

Open `http://127.0.0.1:18766/pair` and enter the one-time code. Treat it as a
credential. It expires after ten minutes, is consumed once and is printed only
by the explicitly invoked operator command. Restart invalidates the code and
browser sessions; request a new code afterward.

## Runtime boundaries

Only ingress publishes a port, and it binds to host loopback. The application
and worker have no network access. Containers run unprivileged, with dropped
capabilities, read-only roots, no-new-privileges and bounded scratch storage.
The application and worker use 512 MiB memory without swap, a 32 process limit
and a 0.5 CPU quota. The host controller owns Docker access; no container gets
the Docker socket. Input is passed through scoped handles, not host paths.

The `static-threat-v1` profile performs offline static inspection. Unsupported
formats and incomplete inspection remain visible in coverage. A `none_detected`
assessment does not establish that an email is safe.

## State and shutdown

The local state and controller configuration use private Docker volumes. Stop
the installation with:

```sh
.venv/app/bin/python -B tools/phishkeen.py status
.venv/app/bin/python -B tools/phishkeen.py stop
```

Stopping removes this installation’s ingress and application containers and
stops its controller while preserving named state volumes. Do not prune Docker
globally or remove the state volume during routine recovery. Backup and restore
commands are available through the operator tool; see
`phishkeen_runtime/maintenance.py` for the authenticated maintenance protocol.

## Verification

Component tests do not require Docker or a dataset:

```sh
.venv/app/bin/python -B tools/test_all.py
```

Container qualification uses synthetic fixtures only. Browser qualification
requires the pinned browser dependencies and a locally installed Chromium. Use
the qualification tools under `tools/` with a new report path when you need to
repeat a runtime check. Do not put pairing codes, email content, browser
storage or credentials into reports.
