# Batch 3 end-of-session handoff

Paused at the owner's request on 15 December 2026. **Batch 3 is unfinished and is
not accepted or qualified for deployment.** The owner has functionally accepted
Batch 2. Do not reopen its completed pairing acceptance without a regression.

## Checkpoints and preserved work

- Accepted Batch 2 checkpoint: `3eb7018515d6969433317ad2cd00c8964556c11d`.
- Completed first Batch 3 milestone:
  `e0a410bfb433dd72595621bd1631316badfcb991`,
  `feat(analysis): add offline threat rule engines and release ledger`.
  All 292 regression tests passed; remote SHA matched. Both Python versions passed
  [CI run 49434984126](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49434984126).
- The subsequent checkpoint containing this document deliberately preserves
  **unfinished integration**, its exact failing regression record and all new
  sources. It must not be described as a passing implementation milestone.

Completed foundation: versioned closed rule catalog; offline URL authority/IDNA,
userinfo, IP, visible-link mismatch and active-scheme observations; From/Reply-To/
display-address/bidi consistency; selected attachment signatures, ZIP directory
paths/encryption/expansion/VBA names and literal PDF action-name observations.
The [release ledger](docs/implementation/release-qualification.md) carries the
remaining release requirements. There is no accuracy, safety or authenticity
claim from these synthetic checks.

Partially integrated work preserved in this checkpoint:

- Strict bounded transfer decoding and allowlisted charset decoding.
- PNG/JPEG QR reading using pinned Pillow 13.0.0 and ZXing-C++ 3.2.2. Real QR
  payload, rotation, malformed-image and pixel-limit tests pass. Native decoding
  is selected only in the resource-limited analysis child.
- Internal MIME body spans without changing descriptor v1 wire fields.
- Fixed subprocess entry point and closed, bounded analysis-output transport;
  rejected unknown rules/parents, altered severity, missing coverage and input
  identity tampering have regression coverage.
- Worker object streaming, app-owned graph/finding IDs, provenance/coverage
  validation and report integration. This integration is **not fully qualified**.
- New `static-threat-v1` manifest/profile, application version 0.3.0, explicit
  unqualified capabilities and build allowlist/package copying.
- Selected operational callers and HTTP fixtures now request the new profile.

The detailed Batch 3 prompt referenced by the owner was not present among the
accessible repository documents/attachments. After clarification the owner
reaffirmed proceeding; work uses the scope carried in the approved Batch 2 prompt
(URL, QR, impersonation, attachment analysis and runtime reliability), existing
contracts and security boundaries. No network enrichment or ML was added.

## Exact verification and known failure

[Aggregate checkpoint result](reports/batch3/session-checkpoint-regression.json):
302 tests executed, **301 passed and one failed**. Source syntax errors: zero.
Locked dependency mismatches: zero. Analysis: 25/25 passed; application: 44/44;
contracts: 73/73; input: 44/44; parser: 74/74; research: 12/12; architecture: 13/13;
runtime: 16/17.

Failing test:
`tests/runtime/test_session.py::SessionTests.test_real_socket_worker_parser_and_durable_snapshot`,
subcase `outcome='completed'`, line 54: actual `partial`, expected `completed`.
The fixture `Subject: inert fixture` has no From header; the new identity analyzer
reports `sender_header_missing_or_ambiguous`. The existing assertion describes
the old MIME-only profile. Do not simply weaken it to accept any terminal state.
Separate a valid From-header complete fixture from an explicitly missing-header
partial fixture, assert all five planned coverage records and then test the real
socket/durable-report path for both. Preserve the failing evidence file.

The earlier [292-test foundation record](reports/batch3/static-foundation-regression.json)
remains unchanged. An initial pipeline test had an incorrectly constructed
`InputLimits()` fixture; that fixture was corrected before this aggregate run,
and the actual limited-subprocess test now passes.

## Outstanding implementation and review

1. Resolve the precise runtime fixture/coverage mismatch above and add adversarial
   real-socket admission cases for advanced nodes, findings and failure coverage.
2. Finish the UI: `phishkeen_app/ui.py` still describes MIME-only inspection and
   assumes every non-original object is a JSON descriptor. New text/raster/QR
   evidence requires bounded inert rendering or metadata-only binary views;
   never render uploaded HTML or navigate extracted URLs. Add finding-to-evidence
   links and truthful profile/coverage messaging. README and implementation docs
   still describe the deployed foundation in places and need final reconciliation.
3. Audit profile migration and all callers, including historical qualification
   helpers. Keep old snapshots immutable and viewable. The Windows browser driver
   retains old MIME-only expectations; it has not qualified this integration.
4. Review aggregate budgets, malformed/encrypted/animated/oversized inputs, symbol/
   output caps, Unicode/charset edge cases, unsupported-type coverage and diagnostic
   specificity. Raster evidence is `PK-GRAY1\0` + network-order width/height + L8
   pixels; fully document and qualify that representation before release.
5. Build a new immutable image and verify effective controls. **No Batch 3 image
   was built or deployed this session.** Actual-container/browser evidence from
   Batch 2 does not qualify these new engines or dependencies.
6. Add real end-to-end threat fixtures and restart/cancellation/resource-exhaustion
   qualification; repeat startup/reanalysis measurements under the fixed 15-second
   analysis budget and 0.5 CPU quota. Do not raise limits to manufacture a pass.
7. Complete the remaining release gates in the ledger, including independent
   detection evaluation, restore activation, separate-device LAN refusal,
   physical power-loss qualification, security/dependency review and accessibility.

## Safe shutdown and data preservation

The normal `tools/phishkeen.py stop` command completed with `stopped: true` and
`state_retained: true`. A subsequent instance-label Docker listing showed **zero
running installation containers**. All six installation volumes (`http`, `ipc`,
`state`, `control`, `credentials`, `host`) were individually verified to exist.
The trusted controller shutdown uses PID/start-time/boot identity checks. No
Docker volume prune/removal, history rewrite, main merge or persistent-data
deletion was performed.

The last built image remains
`sha256:bc5d61a347c0c424ddaed248523f307e296f1a92ed242194c198a96e2e8f5153`
(accepted Batch 2). Application, ingress and workers are intentionally left
stopped. Runtime metadata, private keys, datasets, model files, local screenshots,
databases and ignored investigation evidence remain local and outside commits.

## Exact next implementation step

From PowerShell in the repository, first inspect history/status and read this
handoff. Then reproduce the recorded runtime failure:

```powershell
git status --short
git log -4 --oneline
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B -m unittest discover -s tests/runtime -v
```

Resolve the complete-versus-missing-From fixture distinction with explicit
five-analyzer coverage assertions. Next finish inert evidence rendering before
any Batch 3 container/browser acceptance. Keep the application stopped while
resuming source work; build and qualify a new image only after relevant tests
pass. Preserve both the accepted Batch 2 image and existing state volumes.

Continue tested, audited explicit-path checkpoints with normal pushes and remote
SHA verification. This checkpoint is a safe source backup, **not a release**.
