# Local operation: WSL Ubuntu and rootless Docker

The supported development environment is Linux x86-64 under WSL, the existing
rootless Docker context, and Python 3.13/3.14. Docker Desktop, remote hosting,
multi-user deployment and native Windows execution are not qualified.

From a WSL shell in the repository:

```sh
python3 -m venv .venv/app
.venv/app/bin/python -m pip install -r requirements-app.lock
docker --context rootless info
# Only if the qualified base is absent:
docker --context rootless pull python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
.venv/app/bin/python -B tools/phishkeen.py build
.venv/app/bin/python -B tools/phishkeen.py start
.venv/app/bin/python -B tools/phishkeen.py pair-code
```

Open `http://127.0.0.1:18766/pair` and enter the one-time code. The pair-code
command is an explicitly invoked local operator action that prints a credential
to the operator's terminal. Never copy its output into reports, logs or Git.
Codes expire ten minutes after issuance and are consumed once. The command asks
the running application for a valid code; expired/consumed codes are automatically
replaced without restarting. Repeated calls reuse the same code while at least
two minutes remain, and renew it closer to expiry. Copy only the code from the
latest output; expiry information is printed separately. No code is pre-issued
at startup or read from a file. Restart invalidates issued codes and browser
sessions; run pair-code afterward. The operator command does not open a GUI
or publish to an external service.

The current profile is `static-threat-v1`; old MIME-only snapshots retain their
original manifests and assessments. The [Batch 3 report](../../BATCH3_IMPLEMENTATION_REPORT.md)
links saved synthetic examples and records the actual qualified image. Manual
test inputs live only in ignored `.runtime/demo-inputs/`. Generate them in WSL
with `.venv/app/bin/python -B tools/create_demo_inputs.py`, then upload the benign,
suspicious-link and QR files through New investigation. Neither `none_detected`
nor completed coverage establishes that an email is safe.

Batch 3 qualification commands (use fresh report names; existing evidence is not
overwritten):

```sh
.venv/app/bin/python -B tools/qualify_analysis.py --report reports/batch3/my-analysis.json
.venv/app/bin/python -B tools/qualify_runtime.py --report reports/batch3/my-controls.json
.venv/app/bin/python -B tools/qualify_security.py --report reports/batch3/my-security.json
.venv/app/bin/python -B tools/qualify_faults.py --report reports/batch3/my-faults.json
.venv/app/bin/python -B tools/qualify_reliability.py --report reports/batch3/my-reliability.json
```

Fault/reliability runs intentionally restart the local application and terminate
owned synthetic worker processes. Keep unrelated investigations idle first.
From PowerShell, native headed Chrome qualification is:

```powershell
.venv/windows-browser/Scripts/python.exe -B tools/qualify_analysis_windows.py --report reports/batch3/my-native-analysis.json
```

All fixture generation is local. Decoder packages are used inside the limited
analysis child for real investigations. Credentials are captured only in memory
by qualification drivers; no HAR, browser storage, token trace or email dataset
is exported into reports.

Build always uses the pinned base digest and fully pinned application lock.
`.dockerignore` is an allowlist: source, local assets and contract JSON only.
The resulting immutable image ID is frozen into each run and controller policy.
Rebuild after source changes before restarting; an old image ID deliberately
continues to refer to its old source. Startup does not silently rebuild it.

Startup creates Linux named volumes for the HTTP and worker socket boundaries,
state, the private controller plane and credentials. A finite trusted initializer
uses only CHOWN above the empty capability set. Application, worker and ingress
run unprivileged with all capabilities dropped. Source messages are never bind
mounted. Neither Windows paths nor Docker API endpoints are socket mounts.
The host controller's private configuration/key live in a separate Linux volume
that is never mounted in application, worker or ingress containers. Container
provisioning uses private stdin; no key enters Docker arguments or environment.

Only ingress publishes port 18766, explicitly on host 127.0.0.1. App and worker
use network=none plus the vendored AF_UNIX-only seccomp profile. Their roots are
read-only, scratch is bounded tmpfs, memory is 512 MiB without swap, PID limit 32,
CPU quota 0.5 CPU and no-new-privileges is set. Worker mounts only its read-only
IPC client volume. Disk I/O throttling remains unavailable. The controller's
fixed worker policy independently inspects effective settings before provisioning.

```sh
.venv/app/bin/python -B tools/phishkeen.py status
.venv/app/bin/python -B tools/diagnose_runtime.py
.venv/app/bin/python -B tools/phishkeen.py stop
```

Stop removes this installation's ingress/application containers and stops its
controller, preserving named state volumes, reports and keys. Startup reconciles
abandoned worker generations and app state. After unexpected host loss, inspect
Git and the installation, then run stop/start to recover. Never prune Docker
globally or delete the state volume as a routine restart operation. Stale PID
metadata cannot authorize signalling a reused process.

Component tests need no daemon or private dataset:

```sh
.venv/app/bin/python -B tools/test_all.py
```

Container qualification consumes the fresh pairing code and creates only inert
synthetic investigations in the local development installation. It verifies real
process controls, socket-creation denial, read-only roots, mount separation, input
identity, complete/partial reporting, saving and temporary-input/worker cleanup.
Choose a fresh report path; historical evidence is never overwritten.

```sh
.venv/app/bin/python -B tools/qualify_runtime.py --report reports/batch2/my-container-checks.json
```

For actual Chromium browser qualification, install the separate browser lock and
browser binaries, then run (the driver requests a live code):

```sh
.venv/app/bin/python -m pip install -r requirements-browser.lock
.venv/app/bin/python -m playwright install chromium
.venv/app/bin/python -B tools/qualify_runtime.py --browser --previous-report reports/batch2/container-workflow.json --report reports/batch2/my-browser-checks.json
```

Browser binaries and screenshots remain outside Git. Component CI runs Linux
Python 3.13 and 3.14 with pinned action commits and read-only repository permission.
It does not represent a hosted runner as qualified rootless-container evidence.
Separate-device LAN testing and manual Windows browser coverage remain release
gates even when automated Chromium qualification passes.

Fault qualification deliberately cancels uploads/analysis, kills synthetic worker
and app processes, restarts the controller, and verifies saved snapshot identity.
The security driver checks private-controller authorization, unregistered worker
rejection and preservation/reanalysis policy. Run these only against the local
development installation, with no unrelated work active:

```sh
.venv/app/bin/python -B tools/qualify_faults.py --restart --report reports/batch2/my-fault-checks.json
.venv/app/bin/python -B tools/qualify_security.py --restart --report reports/batch2/my-security-checks.json
```

Both commands restart the installation and request live pairing codes as needed.
Report files are created exclusively; choose a new name for every run. Stop/start
is not needed just to obtain a new code after qualification: run pair-code again.
Tests never print that code. Keep the 15-second analysis budget unchanged while measuring timing;
host contention can cause a truthful partial result even for a small message.

The native Windows Chrome driver uses the installed browser and an isolated
test environment; it never disables the browser sandbox. From PowerShell:

```powershell
# Use the installed Python executable if `python` is not on PATH.
python -m venv .venv/windows-browser
.venv/windows-browser/Scripts/python.exe -m pip install playwright==1.66.0 greenlet==3.5.6
.venv/windows-browser/Scripts/python.exe -B tools/qualify_windows_browser.py --previous-report reports/batch2/container-workflow.json --report reports/batch2/my-windows-browser-checks.json
```

Pairing-specific acceptance uses headed native Windows Chrome and fresh incognito
contexts. It restarts the local development installation, checks two pairing tabs
and reloads, enters the code with both Enter and the button, and demonstrates the
authenticated dashboard. It also verifies that old codes, bootstrap nonces and
sessions fail after restart. Keep unrelated investigations idle before running:

```powershell
.venv/windows-browser/Scripts/python.exe -B tools/qualify_pairing_windows.py --report reports/batch2/my-pairing-checks.json
```

Only redacted request checks are recorded. Screenshots stay in ignored `.runtime/`;
the driver never writes browser storage, HAR, credential values or token traces.
It consumes the test code. Obtain another code privately with
`tools/phishkeen.py pair-code`; no restart is required. A code copied before
restart is invalid. Pairing forms expire after five minutes; reload an old form
after expiry or restart before entering a fresh code.

The complete lifecycle acceptance also waits through the real ten-minute expiry,
demonstrates renewal through the same CLI used by the owner, checks multiple
browser sessions/restarts, and verifies unchanged investigation tables on the
existing installation. Allow approximately eleven minutes:

```powershell
.venv/windows-browser/Scripts/python.exe -B tools/qualify_pairing_lifecycle_windows.py --report reports/batch2/my-lifecycle-checks.json
```

An expired or already-used code needs another pair-code call. A stale pairing page
needs reload. After five rejected attempts within a minute, wait one minute before
retrieving/retrying; retrieval deliberately does not bypass that limit. A CLI
authority-unavailable/restarted error returns no code: confirm the installation
is built/running, then rerun the command. Use the exact address `127.0.0.1:18766`.

Stop the installation before offline backup or restore. Supply an absolute path
in a private Linux directory; the passphrase is read from the terminal and never
placed in command arguments, Docker environment or reports:

```sh
.venv/app/bin/python -B tools/phishkeen.py stop
mkdir -m 700 ~/phishkeen-backups
.venv/app/bin/python -B tools/phishkeen.py backup --archive /home/imamm/phishkeen-backups/checkpoint.enc
.venv/app/bin/python -B tools/phishkeen.py restore --archive /home/imamm/phishkeen-backups/checkpoint.enc
```

Backup uses a finite application-UID maintenance container, the exclusive state
lock and authenticated encryption. Restore creates a fresh Linux volume, checks
integrity and current deletion tombstones, and returns its name without activation.
The old installation remains intact. Switching the application to a restored
volume is a separate operator recovery step; it is not automatic. Restore state
is under that volume's `state` subdirectory. Do not mount the volume root as an
empty replacement database. Validate the recovery target before changing the
installation's fixed state mount.

Linux headless Chromium currently requires host browser libraries. Missing
`libnspr4.so` is an environment dependency failure, not a passing browser test.
Use the native Windows driver or install the documented Playwright dependencies
in a separate qualified Linux environment. Do not bypass sandbox controls to
make a qualification run pass.
