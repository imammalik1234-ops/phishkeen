"""Render an evidence-indexed report; does not run Docker or change source data."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
runs = sorted((ROOT / "results").glob("pkday1-*/tests.json"), key=lambda p: p.stat().st_mtime)
latest = {}
history = []
full = None
for path in runs:
    records = json.loads(path.read_text())
    history.append({"run": path.parent.name, "passed": sum(r["status"] == "PASS" for r in records),
                    "failed": [r["test"] for r in records if r["status"] == "FAIL"]})
    for record in records:
        latest[record["test"]] = record | {"run": path.parent.name}
    if len(records) == 17:
        full = (path, records)
assert full, "complete suite evidence missing"
assert all(record["status"] == "PASS" for record in latest.values()), "unresolved latest automated failure"
env = latest["environment"]["detail"]
ipc = latest["ipc"]["detail"]
limits = latest["resource_limits"]["detail"]
life = latest["lifecycle"]["detail"]
policy = latest["restart_policy_observation"]["detail"]
profile = json.loads((ROOT / "seccomp/source.json").read_text())
windows = json.loads((ROOT / "results/windows-host-http.json").read_text(encoding="utf-8-sig"))
summary = {"overall": "CONDITIONAL_NOT_FULLY_SIGNED_OFF", "runtime": "WSL2 rootless Docker Engine only",
    "latest_automated_groups": {name: {"status": record["status"], "run": record["run"]} for name, record in latest.items()},
    "full_suite": {"run": full[0].parent.name, "passed": sum(r["status"] == "PASS" for r in full[1]),
                   "failed": sum(r["status"] == "FAIL" for r in full[1])},
    "unit_tests": 13, "existing_tests": 12, "http_cases": 23,
    "internal_ingress_port_publication": {"status": "FAIL", "observation": latest["internal_publication_comparison"]["detail"]},
    "regular_bridge_ingress": "PASS", "windows_host_http": windows,
    "manual_browsers": "NOT_TESTED", "separate_lan_device": "NOT_TESTED",
    "https_secure_cookie_profile": "NOT_TESTED", "io_max": "UNAVAILABLE",
    "docker_desktop": "NOT_TESTED", "native_linux": "NOT_TESTED", "history": history}
(ROOT / "results/validation-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
history_rows = "\n".join(f"| `{r['run']}` | {r['passed']} | {', '.join(r['failed']) or 'none'} |" for r in history)
group_rows = "\n".join(f"| {name} | {record['status']} | `{record['run']}` |" for name, record in latest.items())
m = life["measurements"]
report = f"""# PhishKeen — Day 1 Architecture Validation Report

Date: 29 November 2026 (Asia/Singapore).

**Overall: automated POC work completed; final Day 1 sign-off remains conditional.**
The complete suite ran with {summary['full_suite']['passed']} passing groups and
{summary['full_suite']['failed']} failing groups in `{full[0].parent.name}`. Later
focused checks strengthen endpoint ownership and forced-descendant evidence.
Every latest automated group passes. Internal-network ingress publication is a
separately recorded failed candidate, not a passing security property. Real
browser and separate-LAN-device qualification remain NOT_TESTED. No statement in
this report establishes a generally secure or production-ready architecture.

## Scope, baseline, and repository preservation

The authoritative product/PRS/architecture/review/addendum context was supplied in
the conversation and attached Day 1 instructions. No standalone PRS/ADR documents
were located in the existing docs/reports tree. Their absence was not treated as
permission to change the approved product. Three containers, static/offline
operation, no application/worker IP networking, and application-owned persistence
remain the direction. The host controller is not approved and was not implemented.

Initial branch: `chore/rename-phishkeen`. Initial changes: modified `.gitignore`
and `phishing_ui.py`; untracked docs/reports/scripts/tests. All **23** pre-existing
source/research/report files in the baseline hash map remained byte-identical.
The only new tree is `poc/day1-architecture-validation/`. No commits, pushes,
resets, research-data processing, model loading, or private-email inspection took
place. Existing tests use their own synthetic temporary fixtures.

Evidence: `results/initial-git-status.txt`, `results/repository-baseline.json`, and
each run's `repository_preservation` result. The baseline was recorded after the
first POC files were added, so its Git status additionally lists the new poc tree.

## Exact execution environment

| Item | Observed value |
|---|---|
| Platform | Windows-hosted source; Ubuntu WSL2; **not Docker Desktop** |
| Distribution | {env['OperatingSystem']} |
| Kernel | {env['KernelVersion']} |
| Architecture | {env['Architecture']} |
| Docker Engine/client | 29.10.1 / 29.10.1 |
| Compose | {env['compose']} |
| Docker context | rootless |
| Endpoint | {env['endpoint']} |
| Storage | {env['Driver']} |
| Cgroups | v{env['CgroupVersion']}, {env['CgroupDriver']} driver |
| Rootless user service | active |
| Rootful service/socket | inactive / inactive |
| Host-side Python | 3.14.4 |
| Container Python | 3.13.18; standard library only |
| Runtime-visible memory/CPUs | {env['MemTotal']} bytes / {env['NCPU']} CPUs |
| Official base image | `{latest['build']['detail']['base']}` |

The rootless daemon was checked before each run; every Docker command explicitly
selected rootless. No daemon, firewall, WSL, service, or host networking settings
were changed. Engine warnings report no cpuset, io.weight, or io.max support.
Disk bandwidth/IOPS throttling was **not enforced or claimed**. These results do
not qualify native Linux, Docker Desktop, other architectures, or the previously
conflicting Windows edition/build identity.

## Commands and procedures

From PowerShell in the repository:

```powershell
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/poc/day1-architecture-validation/run.py
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/poc/day1-architecture-validation/run.py --cases ipc,lifecycle
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/poc/day1-architecture-validation/run.py --cases effective_boundaries,lifecycle
```

The first dependency operation downloaded the official Python base image. The
build then used its immutable digest and no build network. Preparation vendored
Moby's default seccomp source and license and recorded source hashes. No pip/npm
installation occurred. `run.py` performs preflight, unit tests, existing synthetic
repository tests, build, temporary volume initialization, deployment, selected
runtime cases, and finally targeted cleanup/preservation checks. Exact argv,
stdout/stderr, exit status, and durations are in each `commands.json`. Unit and
existing-test results are in `tests.json`; focused runs include only their selected
runtime cases. Later runs include `source-sha256.json` for source traceability.

## POC-01 — Unix sockets and bounded IPC: PASS (POC scope)

Both endpoints are created by application UID 10001. Observed HTTP socket:
UID/GID **10001:20001**, mode **0660**, parent **0750**. Observed worker socket:
**10001:20002**, **0660**, parent **0750**. Both use separate Docker named volumes
stored in the Linux-managed rootless Docker data location, not Windows bind mounts.

Ingress UID 10000/group 20001 and worker UID 10002/group 20002 connect through
read-only client mounts. Client create/unlink/rename attempts return EROFS (30).
Unauthorized UID/GID 10999:20999 is denied (EACCES/PermissionError). Ingress has
neither the worker socket nor application-state mount. Duplicate endpoint owner
locking is rejected. Abrupt application termination leaves sockets that its new
owner successfully identifies and replaces on restart.

The frame is a 4-byte unsigned big-endian length plus at most 4096 JSON bytes.
Tests cover valid messages, malformed JSON, truncated and oversized frames,
duplicate jobs, out-of-order sequence, stale generation, stalled reads,
absolute slow-frame deadlines, bounded blocked writes, and reconnect after restart.
The integration stalled client closed after {ipc['frames']['stall_closed_seconds']:.3f}s.
The send-block test uses a local socketpair; it is not a production stream-credit
implementation. The listener caps active IPC clients at four.

Observed stages are `received`, `accepted`, `committed`. The integration transaction
took {ipc['frames']['commit_delay']:.3f}s with an intentional 0.3-second commit delay.
The server flushes its synthetic marker and directory before committed ACK.
Lost final ACK/retry does not create a duplicate marker. A deterministic test-only
commit gate supports kill-before-commit; incomplete work never receives success.
This does not establish power-loss durability or the Day 2 production protocol.
Generations here reject stale messages; production credential provisioning,
leases, and authenticated generation identity remain design work.

## POC-02 — No usable IP networking: PASS for tested paths

Positive control: network-none alone still allowed IPv4/IPv6 TCP/UDP socket
creation. Loopback connection to a closed local port returned ECONNREFUSED (111),
which is not a strict socket-denial result.

Under the derived filter, IPv4/IPv6 TCP/UDP creation, raw/packet creation, and direct
libc IP/packet `socketpair` returned EPERM (1). Loopback attempts failed at socket
creation. DNS resolution failed (gaierror -3); no external destination was contacted.
Unix socketpair and actual application-worker IPC continued to work. These checks
ran in application and worker exec probes and fresh analyzer child processes.
Worker startup and application startup descriptor inspection found no inherited IP
sockets. This finite descriptor observation is not a claim about every possible
future launcher or executable.

Effective runtime configuration shows network-none, no published app/worker ports,
nonroot UIDs, read-only roots, no added capabilities, and only assigned mounts.
Process `/proc/1/status` additionally shows **CapEff=0**, **NoNewPrivs=1**,
and **Seccomp=2** for the three roles. Socket behavior establishes enforcement
beyond configuration inspection. Namespace escape and kernel exploit resistance
were not tested.

Candidate source SHA-256: `{profile['upstream_sha256']}`.
Candidate SHA-256: `{profile['candidate_sha256']}`.
The candidate retains default deny, allows socket creation only for AF_UNIX,
and removes socketcall, io_uring, ancillary-message receive, and pidfd_getfd paths.
It qualifies x86-64 only, is not asserted identical to this Engine's compiled-in
profile, and requires production syscall review.

## POC-03 — Loopback ingress and fixed forwarding: PASS locally; LAN NOT_TESTED

The working ingress-only regular bridge publishes **127.0.0.1:18765**, confirmed
both in Docker inspection and the WSL host `ss -ltn` listener. WSL HTTP access and
an independent Windows host HTTP request returned **200**. The app is reached by
its fixed Unix socket; there are no app/worker published ports. Ingress has no
state, worker IPC, or Docker mounts.

CONNECT, absolute-form targets, scheme-relative targets, and upgrade requests are
rejected. Host/Origin/CSRF/session tests ran through the relay. The relay has no
upstream selector. Python's early // normalization was addressed by validating
the original request target.

**Failed alternative:** an otherwise ready ingress on a Docker internal network
returned connection refused from host loopback. A controlled same-image comparison
reproduced this while the regular bridge returned 200. The experiment completed,
but the internal-network port-publication candidate is **FAIL**, not silently
converted to a pass. `compose.internal.yaml` preserves that candidate.

The ingress's regular bridge is IP-capable; unrestricted ingress egress was not
qualified as blocked. This does not weaken the approved no-IP requirements for
application/worker, but prevents claiming that every container is egress-isolated.
If ingress egress denial becomes mandatory, it is a separate unresolved deployment
restriction. A separate LAN device must attempt Windows/WSL host addresses before
LAN isolation is accepted. IPv6 publication is absent and was not separately enabled.

## POC-04 — Resource limits and lifecycle: PASS for exercised workloads

| Exercise | Observed evidence |
|---|---|
| CPU quota | `cpu.max=25000 100000`; process used {limits['cpu']['cpu']:.3f}s CPU in {limits['cpu']['wall']:.3f}s wall time; 28 throttled periods |
| PID cap 16 | Spawn failed with EAGAIN (11) after {limits['pids']['spawned']} child launches |
| Memory cap 40 MiB, swap ceiling 40 MiB | OOMKilled=true; exit 137 during a bounded maximum-128-MiB allocator |
| Read-only root | Write failed EROFS (30) |
| Private 4-MiB tmpfs | Marker write/read succeeded; marker absent after restart/replacement |
| Writable-layer control | Synthetic /tmp marker survived stopping/starting the same container |
| Replacement | New container ID; empty new scratch |

Measured single-trial timings from the latest lifecycle run:

| Measurement | Seconds |
|---|---:|
| Create/start return | {m['create_start_seconds']:.3f} |
| Synthetic process-tree readiness | {m['ready_seconds']:.3f} |
| Cooperative stop | {m['cooperative_stop_seconds']:.3f} |
| Replacement create/start return | {m['replacement_create_start_seconds']:.3f} |
| Forced stop after 1-second grace | {m['forced_stop_seconds']:.3f} |

These are individual measurements, not p95/p99 evidence or a sustained latency
acceptance result. Cooperative and forced termination include detached harmless
descendants. Docker top identities were matched to WSL host /proc start times;
the same PID/start-time identities were absent after termination. The stopped
container also reports not running and refuses Docker top. No production controller
was installed: every lifecycle operation was a finite disposable test command.

The restart-policy exercise used the same container ID across five executions,
including a run lasting about 10.2s. Measured exit-to-next-start intervals were
{', '.join(f'{value:.3f}s' for value in policy['exit_to_next_process_start_seconds'])}.
These include roughly two seconds of runtime overhead and do not isolate or prove
the backoff reset algorithm. Manual stop suppressed further restart.

Docker documents 100-ms exponential backoff capped at one minute, reset after at
least ten seconds running. A restart keeps the existing container/filesystem and
cannot independently stop a running hung supervisor. See the official
[restart reference](https://docs.docker.com/reference/cli/docker/container/run/#restart-policies---restart).

## POC-05 — Browser/session harness: PASS via clients; browser qualification OPEN

Thirteen unit tests include protocol and browser policy; 23 HTTP cases cover the
fixed relay, exact Host, forwarded-header rejection, missing/null/cross-origin
Origin, no CORS wildcard, no mutating GET, known-fixture single-use pairing,
authorization, CSRF mismatch, logout/token reuse, CSP/frame headers, escaping,
and inert defanged URLs. Expiry is exercised using a deterministic unit clock;
it is not represented as a real-browser expiry test.

Sessions are server-managed random tokens. Cookies are HttpOnly, host-only,
SameSite=Strict, Path=/. **Secure is not set in this HTTP-only harness.** HTTP versus
HTTPS and the final cookie policy remain provisional. The known pairing string
is a synthetic fixture, not a secure bootstrap implementation. There are no CDN
assets or active source previews. The cross-origin fixture was created but not
opened in a browser. Curl/HTTP-client tests do not prove iframe blocking, browser
cookie behavior, CORS enforcement, or DNS-rebinding resistance in real browsers.

NOT_TESTED: Edge/Chrome/Firefox rendering, true cross-origin form/fetch/iframe
behavior, live rebinding, HTTPS/Secure-cookie behavior, browser session expiry,
and malicious-extension/local-process threats. No local CA or certificate bypass
was used. Manual browser and LAN tests remain final sign-off gates.

## POC-06 — Crash cleanup: PASS for synthetic marker protocol

Executed: deliberate worker-process exit 17; worker container kill; abrupt
application PID1/container kill and restart; interrupted socket streams; lost final
ACK; stale sockets; incomplete temporary marker; worker replacement. Old generation
messages are rejected, fresh transactions commit, and worker cleanup cannot remove
the application-only marker volume. Application-owned marker survives; incomplete
partials are removed at startup without promotion to committed success.

This is not a database/object-store implementation or recovery qualification.
SQLite modes, transactional evidence retention/deletion, backup/restore, full-disk
encryption coverage, and power-loss durability remain NOT_TESTED here, as excluded
from this batch. No report implies that these are already implemented.

## Failures, corrections, and latest evidence

| Run | Passing groups | Failed groups |
|---|---:|---|
{history_rows}

Earlier failures remain in their original JSON. Two initial deployment failures
led to the controlled internal-network publication comparison. The initial IPC
stall check inherited the handshake's shorter client timeout, causing a deadline
race; resetting the observation timeout fixed it. Scheme-relative HTTP targets
needed original-request-line inspection. The initial kill-before-commit used a
timing guess and missed its window; a bounded explicit test gate replaced it.
The strengthened forced-descendant witness initially ran before child readiness;
waiting for the workload's explicit ready signal fixed that test. No failing
test was suppressed or changed to SKIP to obtain a green run.

A one-off supplemental security-status probe occurred after its run had already
cleaned up, so it could not sample those containers. The later executable
effective-boundaries test records and asserts the actual process status instead.

Latest result per group (focused reruns supersede only affected groups):

| Group | Latest status | Evidence directory |
|---|---|---|
{group_rows}

## Cleanup and retained artifacts

Each run's cleanup checks report no own containers, volumes, or networks remaining.
Cleanup targeted exact created names and unique labels, never prune. The built POC
image tags were removed. The official Python dependency image and build cache are
retained; no unrelated resource was removed. A separate final inventory is recorded
in `results/final-inventory.json`. Results and POC source remain for review.

## Architecture impact and outstanding decisions

| Decision | Impact |
|---|---|
| Three-container topology | Preserved; temporary init/test containers are test tools only |
| No IP in application/worker | Tested candidate works on this WSL rootless runtime |
| Two application-owned Unix endpoints | Read-only clients and numeric permissions demonstrated |
| Ingress networking | Regular bridge works; internal publication candidate failed here |
| One investigation per worker lifetime | Controlled replacement demonstrated; production orchestration unresolved |
| Host lifecycle controller | Not approved and not implemented |
| Persistent supervisor alternative | Still requires explicit lifecycle/isolation trade-off approval |
| HTTP/HTTPS and bootstrap | Provisional; harness is not the production mechanism |
| SQLite/object store, retention, encryption | Approved direction preserved; implementation/recovery not tested |
| Other platforms | No Desktop/native-Linux support claim |

There is no remaining failed latest automated no-IP/socket/resource assertion.
Release-critical open gates are real-browser/LAN qualification, production syscall
review, and a human-approved lifecycle/credential mechanism. Unavailable disk I/O
throttling must remain an explicit platform limitation; do not promise it in later
contracts. A compromised supervisor cannot be forced to exit by restart policy alone.

## Day 1 acceptance and Day 2 recommendation

| Criterion | Status |
|---|---|
| Existing repository intact | PASS: baseline hash comparison |
| Rootless WSL engine confirmed | PASS |
| Socket communication/ownership | PASS |
| Application/worker IP restrictions tested | PASS, named tested paths only |
| Ingress publication/fixed forwarding | PASS locally; LAN NOT_TESTED |
| CPU/memory/PID enforcement examined | PASS; disk I/O limitation recorded |
| Worker descendant termination | PASS, cooperative and forced host-PID witnesses |
| Browser executable controls and limitations | PASS for unit/HTTP; manual browsers NOT_TESTED |
| Crash/incomplete-job exercises | PASS |
| Complete POC suite executed | PASS, then focused strengthening tests |
| Detailed results report | PASS |
| Temporary runtime resource cleanup | PASS per run; final inventory recorded separately |

The automated execution deliverables are complete. **Do not treat Day 1 as fully
signed off** while LAN and browser qualification remain outstanding. No real email
should be introduced on the basis of this POC alone. The precise next validation
action is to repeat the running harness in Edge/Chrome/Firefox and test reachability
from a separate LAN device. Day 2 may use these measured constraints for review,
but must not silently choose the unapproved controller, freeze the demonstration
protocol as production, or begin email parsing. Obtain the lifecycle decision before
finalizing generation/lease/acknowledgement contracts.
"""
(ROOT / "DAY1_ARCHITECTURE_VALIDATION_REPORT.md").write_text(report)
print(json.dumps({"report": str(ROOT / "DAY1_ARCHITECTURE_VALIDATION_REPORT.md"),
                  "full_suite": summary["full_suite"], "overall": summary["overall"]}))
