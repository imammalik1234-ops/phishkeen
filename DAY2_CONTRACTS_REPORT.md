# PhishKeen — Day 2 Contracts Report

Date: 29 November 2026, Asia/Singapore.

**Day 2 contract baseline completed and tested.** Schema/API/protocol version
1.0.0 now defines machine-readable structures, pure validation/admission models,
synthetic fixtures and executable tests. This is not a production application or
a statement that Day 1's conditional security qualification is complete.

## Repository and Day 1 review

Branch remained `chore/rename-phishkeen`. Initial status contained modified
`.gitignore` and `phishing_ui.py` and untracked docs, poc, reports, scripts and
tests. The baseline in `docs/contracts/v1/results/initial-state.json` hashes
**76 pre-existing files**, including all Day 1 deliverables; final comparison
found **zero changed/missing baseline files**. New files are confined to the
contract documentation, reference package, contract tests/fixtures, new tools and
this report. No existing research source, result, test or Day 1 artifact was edited.

Reviewed the Day 1 report, effective Compose configuration, executable framing/
IPC modules, validation summary and recorded effective runtime results. PRS v0.2,
architecture proposal, review feedback and addendum remain authoritative from the
supplied conversation context; no duplicate standalone originals were invented.

Carried forward unchanged: socket/permission and no-IP tests passed their scope;
internal-network ingress publication failed; regular-bridge ingress and Windows
loopback succeeded; real browsers/LAN remain untested; disk I/O throttling is
unavailable; the host controller is unapproved. No containers, services or network
configuration were started/changed for Day 2. No dependencies were installed.

## Deliverables and versions

| Location | Created deliverables |
|---|---|
| `docs/contracts/README.md` | Entry point linking the existing Day 1 report |
| `docs/contracts/v1/contracts.schema.json` | Draft 2020-12 bundle, **72 definitions**, local references only |
| `docs/contracts/v1/api-routes.json` | **14** method/route contracts, parameter schemas, responses, statuses and error catalog |
| `docs/contracts/v1/lifecycle.json` | Formal application-owned investigation/run event transitions and terminal states |
| `docs/contracts/v1/transformations.json` | Closed transformation names, version and representation pairs |
| `docs/contracts/v1/limits.json` | Bounded reference profile with provisional operational targets |
| `docs/contracts/v1/persistence.json` | Storage, deletion-task, scratch transitions and explicit retention assumptions |
| `docs/contracts/v1/*.md` | Versioning, lifecycle, API, IPC, evidence/report and recovery specifications |
| `docs/contracts/v1/requirements-validation.txt` | Exact already-installed validation dependencies |
| `phishkeen_contracts/` | Strict JSON/schema checks; lifecycle, graph/report/API checks; authenticated in-memory IPC admission; snapshot/backup invariants |
| `tests/contracts/` | Three test modules, shared synthetic harness, ten JSON fixture files |
| `tools/build_contract_schemas.py` | Maintainable source for schema/route/transform/limit JSON |
| `tools/build_contract_fixtures.py` | Deterministic harmless examples; no email/image parsing |
| `tools/check_contracts.py` | Recorded tests and baseline-preservation check |
| `docs/architecture/decisions/ADR-004-contract-boundary.md` | Explicit unresolved lifecycle/provider boundary; no orchestration approval implied |

Schema, API and worker protocol are independently identified as **1.0.0**.
Unknown fields, unsupported versions, invalid UUID types/timestamps, duplicate
keys, floats/nonfinite numbers, excess nesting/collections and invalid Unicode
are rejected. PK-JSON1 canonical bytes precisely define signature/snapshot input.
This is a tested pre-production baseline, not a runtime release version claim.

## Completed and tested

**API:** all proposed routes have request/response/error contracts, security and
path requirements, strict fields and status mappings. Valid examples exercise
every route. Invalid IDs, unauthorized access, CSRF/Origin rejection, query limits,
unknown response fields, unsupported inputs and route-specific success states
are tested. Raw-input transport metadata is specified without implementing body
receipt. Public errors use stable codes, generic safe messages, retryability and
diagnostic identifiers. History pagination and business preconditions are explicit.

**Lifecycle:** every declared event/transition is tested against valid and invalid
events; terminal immutability, worker authority rejection, restart interruption,
cancellation-before-commit and completion-before-cancellation are exercised.
Coverage outcomes remain separate from run states. Storage transitions and
verified-restore requirements are tested without a storage engine.

**Evidence:** the graph includes raw → parsed → MIME → decoded bytes → text →
URL → domain and an image → QR → URL branch using synthetic byte placeholders.
Tests reject unknown parents, self-reference, a type-valid cycle, duplicate IDs,
missing objects, incompatible transformations/representations, cross-investigation
and cross-run references, invalid locators, hash/length mismatches and swapped
objects. Schema validity and digest equality never upgrade analyzer semantics
to independently verified evidence. Offsets are optional only through explicit
locator alternatives; no original byte positions are invented.

**IPC/admission:** schemas cover challenge/hello, generation registration/readiness,
job/lease/input receipt, heartbeat/progress, observations, object grants/transfers,
cancellation, terminal, all three acknowledgement stages and shutdown. The
reference model checks HMAC, scopes, nonces, image/manifest identity, sequences,
unique message IDs, lease/heartbeat expiry, credit windows, object and cumulative
wire/data budgets. Control metadata also consumes output budget, and the
4096-control-message lifetime cap bounds ID tracking. Binary MACs bind stream,
offset, data and run/generation/lease context. Worker locators use opaque handles,
not storage IDs. Paths, commands, trust instructions, final assessments and Docker
settings fail strict schemas. Known-rule false statements can survive only as
explicitly unverified analyzer claims; no algorithm claims to recognize all lies.

Input acknowledgement must match the assigned input handle/stream/hash/length
before inspection observations are admitted. Tests exercise forged authority,
stale epochs/generations, expired leases, ordering, malformed frames, bad/swapped
objects, invented coverage, excessive output, terminal counts, cancellation and
commit replay. Repeated committed terminal returns the original outcome; normal
shutdown acknowledgement is rejected before commit. Persistence callback tests
model eligibility, not actual durable database completion.

**Reports/capabilities:** completed/partial/interrupted fixtures, all seven
coverage outcomes, frozen coverage-plan accounting, trust section consistency,
human-report source binding, qualitative assessment, contributing references and
immutable snapshot/reanalysis behavior are validated. Reports retain uncertainty
and the mandatory no-safety-inference notice. Capability tests reject qualified
rows without known analyzers/profile/qualification metadata. Fixture qualification
is explicitly synthetic, never a claim about installed real analyzers.

**Persistence:** byte/manifest checks validate a synthetic backup set, reject
missing/corrupt bytes, and prohibit temporary objects. Normative reconciliation,
deletion, expiry, preservation and restore activation rules are documented.
SnapshotLedger is an in-memory test oracle, not a database. No SQL schema or
production object store was implemented.

## Commands, environment and results

Exact final command from PowerShell:

```powershell
wsl.exe -d Ubuntu -- python3 -B /mnt/c/Users/imamm/Documents/GitHub/PhishKeen/tools/check_contracts.py
```

The runner executes these commands with the repository on PYTHONPATH and
PYTHONDONTWRITEBYTECODE=1:

```text
/usr/bin/python3 -B -m unittest discover -s tests/contracts -v
/usr/bin/python3 -B -m unittest discover -s tests -v
```

Final evidence: `docs/contracts/v1/results/checks-1795944151263929357.json`.
The exact argv, stdout/stderr, durations, versions, branch/status and preservation
comparison are stored there. Earlier 63/67/68-test runs are retained as the suite
grew; none had a failed test. Final results:

| Suite | Tests | Failures/errors | Observed duration |
|---|---:|---:|---:|
| Contracts | **70** | **0** | 4.200 seconds unittest runtime |
| Existing synthetic repository tests | **12** | **0** | 0.042 seconds unittest runtime |
| Baseline files compared | **76** | **0 changed/missing** | recorded by runner |

The lifecycle test enumerates all declared events against all six nonterminal
states using subtests; the API test exercises all 14 routes. These cases are not
inflated into extra unittest-method counts. Invalid/adversarial cases pass when
the expected rejection is observed; no failure was converted into a skip.

Execution used WSL Python **3.14.4**, jsonschema **4.19.2**, referencing **0.36.2**,
attrs **25.4.0**, jsonschema-specifications **2023.12.1**, rpds-py **0.27.1**.
No Docker runtime test was rerun, and no claim of runtime integration follows
from these pure tests. Schema design follows
[Draft 2020-12](https://json-schema.org/draft/2020-12/json-schema-core);
validation uses the explicit Draft202012Validator and enabled timestamp checks,
consistent with the [validator documentation](https://python-jsonschema.readthedocs.io/en/stable/validate/).

## Completed definitions, not yet integration-tested

- Actual HTTP handlers, session/Origin middleware and public error mapping.
- Actual-byte upload admission, staging quotas, interrupted receipt and parser
  invocation suppression. Only metadata and required invariants are defined.
- Live Unix-socket reader/writer for the v1 64-KiB/256-KiB profile, absolute I/O
  deadlines, heartbeat scheduling, input spooler, ACK emission and reconnect.
- Runtime identity attestation, key delivery and secure trusted registration.
- Actual byte-to-provenance parser mapping, analyzer qualification, rule execution
  and qualitative aggregation/correlation handling.
- HTML/text rendering, escaping verification, safe downloads and browser behavior.
- SQLite/object-store commits, fsync/power-loss durability, deletion reconciliation,
  full backups/restores, encryption/ACL verification and retention scheduling.

The schemas and pure reference checks define those interfaces. Flags, hashes,
HMACs and test callbacks are not proof that these integrations already exist.

## Provisional and outstanding decisions

1. 64-KiB control / 256-KiB binary chunks, output/windows/deadlines and resource
   targets remain provisional until measured under the intended production
   workload. Day 1 used smaller frames; its throughput does not qualify v1 limits.
2. The host lifecycle controller is unapproved. Day 2 specifies the registration
   interface but implements no provider, grants no Docker access and chooses no
   persistent-supervisor fallback. Live dispatch must fail closed without approval.
3. Local HTTP versus HTTPS, Secure-cookie policy and real-browser bootstrap/session
   qualification remain open. No CA was installed or warning bypassed.
4. Saved-report retention of 30 days remains a proposed configurable default.
   Preserved-evidence duration is a separate human policy choice; unset means
   preservation admission disabled, not indefinite retention.
5. Actual SQLite durability selection and host full-disk-encryption coverage remain
   separate validations. Automatic external backup stays disabled.

Day 1 blockers remain: manual Edge/Chrome/Firefox and separate-LAN-device tests,
production syscall review, approved lifecycle/key provisioning. The internal
ingress candidate failed; the regular bridge worked. Disk I/O throttling is
unavailable. No Docker Desktop or native Linux compatibility claim is added.

## Acceptance and readiness for Day 3

All nine Day 2 acceptance items are satisfied **at the contract/reference-test
level**: versioned API/IPC schemas; tested states; validated provenance/trust;
explicit worker admission; uncertainty/coverage-preserving reports; retention/
recovery semantics; passing tests; unchanged research/Day 1 work; and named fields,
formats, IDs and errors ready for the next engineer.

Day 3 can implement the bounded .eml admission foundation against these contracts.
It must not silently choose orchestration, advertise unqualified analyzers,
dispatch without trusted registration, or treat unresolved Day 1 gates as passed.
Day 3 implementation was **not started**. No production handlers, UI, email parser,
inspectors, enrichment, QR/ML, database engine, deployment or host controller were
added. No commit or push was performed.
