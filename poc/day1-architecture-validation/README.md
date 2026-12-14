# Day 1 architecture validation POC

Disposable synthetic harness only. This does not implement PhishKeen's production
application, email parser, evidence store, worker contract, or host controller.
The repository's pre-existing source, research files, and reports are preserved.

## Runtime and execution

Run against **rootless Docker Engine inside Ubuntu WSL2**, not Docker Desktop.
`run.py` checks the selected context, server rootless flag, user service, and
inactive rootful service/socket, and always passes `--context rootless` to Docker.
It aborts rather than selecting another daemon. Ports 18765 and 18766 must be free.
Do not run two suites concurrently.

From PowerShell in the repository:

```powershell
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/poc/day1-architecture-validation/run.py
```

There are no pip/npm dependencies. The saved base-image digest is
`python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3`.
The runner expects the recorded local `python:3.13-slim-bookworm` image, records its
actual digest each run, and builds without RUN instructions or build networking.
For strict reproduction, ensure the local tag resolves to the recorded digest;
do not silently substitute a different image. The initial official image download
was an explicit build dependency operation, not sample analysis/network egress.

`prepare.py` was executed once: it recorded hashes of pre-existing files and
vendored the official Moby seccomp profile/license. **Do not rerun it over the
existing baseline.** Reuse the saved profile and `seccomp/source.json`. On a fresh
checkout, review and explicitly run preparation once, then obtain the recorded
image digest before executing the suite. No daemon/service settings are changed.

## Components and tests

| Location | Responsibility |
|---|---|
| `src/protocol.py`, `src/ipc.py` | Bounded 4-byte length prefix; 4096-byte frames; absolute 0.75-second frame read deadline; owner lock and stale socket cleanup |
| `src/exercise.py` | Container-side IPC integration and permission assertions |
| `src/network_probe.py` | Direct IP socket/socketpair rejection; inherited descriptors; analyzer child; Unix positive control |
| `src/http_harness.py`, `src/browser.py` | Fixed Unix upstream and synthetic Host/Origin/session/CSRF checks |
| `src/workload.py` | Bounded CPU/memory/PID, process tree, failure, and restart-policy workloads |
| `tests/test_unit.py` | Executable protocol and security-policy unit tests |
| `run.py` | Runtime/integration test cases, structured evidence, targeted cleanup |
| `compose.yaml` | Three running roles, separate named socket volumes, loopback-only ingress publication |
| `compose.internal.yaml` | Internal-ingress-network comparison setting, not the working default |

The application creates both socket endpoints. UID/GID and permissions are
asserted behaviorally. Worker and ingress clients mount their assigned socket
volume read-only. A temporary initialization container assigns volume ownership;
it is not a fourth running application service. A synthetic application-owned
marker volume exercises commit ordering and crash cleanup, without a database.

The harness pairs once with **`synthetic-poc-code`**, intentionally a known fixture,
not a production bootstrap secret. Session tokens/CSRF values are random and
server-managed. HTTP cookie attributes are HttpOnly, SameSite=Strict, Path=/,
host-only. Secure/HTTPS qualification remains open; no CA is installed. The
synthetic interrupted job has a bounded test-only commit gate so scheduling does
not decide whether the crash precedes commit. These are not Day 2 contracts.

## Evidence and cleanup

Each execution writes a new `results/pkday1-<id>/` containing `tests.json`,
`commands.json`, and `environment.json`. Earlier failures are retained. PASS means
the named assertions passed on this runtime, not that the entire architecture is
secure. `results/windows-host-http.json` is a separate Windows HTTP-client check.
See `DAY1_ARCHITECTURE_VALIDATION_REPORT.md` for authoritative result limitations.

The finite driver uses only unique `pkday1-` resource names. Its `finally` cleanup
removes its Compose stack, own test containers, exact created volumes/networks,
and own image tag. No prune commands or unrelated resource removal are used.
The downloaded official base image and Docker build cache remain as dependencies;
they are not running services, test volumes, or test networks.

If the host kills the driver before `finally`, inspect the exact project ID in
the result directory. Remove only resources whose recorded names and ownership
labels match that run. Do not use broad prune commands. Never deploy this driver
as the proposed host-side lifecycle controller: it is a finite test script only.

## Manual qualification still required

The suite uses HTTP clients and direct assertions. It does not claim browser or
LAN qualification. In Edge, Chrome, and Firefox, test framing, cookie behavior,
cross-origin forms/fetches, null Origin, localhost-port differences, session expiry,
and inert rendering. `fixtures/cross-origin.html` supports those manual tests when
served from a distinct controlled local origin; it is never loaded automatically.
From another LAN device, confirm the Windows and WSL host addresses cannot reach
port 18765. IPv6 publication is deliberately absent and has no positive-access
qualification. Docker Desktop and native Linux need independent suites.
