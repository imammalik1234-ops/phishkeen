# Release qualification ledger

The owner accepted Batch 2 at the functional level on 15 December 2026, after
checkpoint `3eb7018515d6969433317ad2cd00c8964556c11d`. Pairing and dashboard manual
acceptance are complete. This acceptance permits Batch 3 implementation; it does
not qualify a professional release or erase historical failed checks.

The [Batch 2 report](../../BATCH2_IMPLEMENTATION_REPORT.md) and
[pairing lifecycle evidence](../../reports/batch2/pairing-lifecycle-remediation.md)
remain the historical authorities. Do not repeat completed Batch 2 acceptance
unless a changed component or a discovered regression requires it.

On 17 December 2026 the owner authorized Batch 4 and accepted Batch 3 for
progression. This supersedes the earlier hold on starting Batch 4. Outstanding
manual acceptance and professional release requirements below remain open unless
supported by new evidence. Batch 5 remains unauthorized.

| Gate | Status entering Batch 3 | Required evidence before closure |
|---|---|---|
| Local Windows Chrome pairing/dashboard | Functionally accepted by owner | Closed for Batch 2; targeted regression when authentication changes |
| Advanced offline threat analysis | Implemented and development-tested; Batch 3 accepted for progression to Batch 4 | [Batch 3 evidence](../../BATCH3_IMPLEMENTATION_REPORT.md) covers actual worker/browser integration; outstanding manual/release qualification and production effectiveness remain separate gates |
| Detection effectiveness | Open | Licensed, privacy-reviewed benign/phishing/uncertain data, independent source/time-separated evaluation and explicit release acceptance criteria; no accuracy or ML claim from synthetic fixtures |
| Repeated runtime readiness/reanalysis | Development cycles passed; release performance open | Three fresh workers plus three restart/reanalysis cycles passed on the recorded image; larger latency distribution, service-level targets and host contention remain unqualified |
| Bounded worst cases | Development limits passed; full release pressure profiling open | Exact 4 MiB input, early oversize rejection, transfer/pixel/animation/object limits, cancellation and deadlines passed; broader memory/CPU/storage pressure profiles remain required |
| Separate-device network refusal | Open | Actual connection attempts from a different device; loopback configuration alone is insufficient |
| Physical power-loss/storage durability | Open | Supported-platform power-loss qualification; SIGKILL evidence is insufficient |
| Restore activation and upgrade/rollback | Open | Activate and verify a restored installation without overwriting the original; supported upgrade/rollback drill and recovery instructions |
| Independent security/supply chain | Open | Adversarial review, dependency/base-image vulnerability review, reproducible artifact provenance and vulnerability-response process |
| UI/accessibility/browser support | Batch 4 Chrome product/keyboard/375px/820px checks and sampled contrast passed; owner review and full release gate open | [Batch 4 evidence](../../BATCH4_IMPLEMENTATION_REPORT.md) records 45 native product checks and analysis workflows; independent screen-reader review, full state/contrast/zoom coverage and declared browser/platform support remain; Chrome automation does not qualify Edge/Firefox or certify WCAG compliance |
| Release operations | Open | Capacity limits, installer/operator support, artifact signing and documented supported deployment |
| Disk-I/O throttling | Unavailable | Do not advertise enforcement; reassess supported platform before changing this status |

Batch 3 retains the three-container topology plus trusted host controller. No
container receives Docker API access. Analysis remains offline: no URL fetching,
DNS/reputation queries, attachment execution or email HTML rendering. Findings
remain evidence-backed observations, not proof of intent, sender authenticity,
compromise or safety. No numeric risk/confidence score is authorized.

Preserve investigation data, immutable old snapshots, datasets and historical
verification evidence. Checkpoint coherent milestones with relevant passing tests,
explicit staging, staged-content audit, conventional messages, normal pushes and
matching remote SHAs. Do not merge into main.
