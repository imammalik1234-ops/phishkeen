# Product redesign Batch 1: implementation checkpoint

Status on 20 December 2026: implemented first pass; **not accepted or complete**.

## Delivered in this milestone

The consumer introduction leads with inspecting an original email, understanding
a link, and following evidence. The original report, evidence, history, settings,
diagnostics, upload and pairing flows remain connected to their existing APIs.
Warm paper, evergreen, lime, serif headlines and an original envelope/lens
illustration replace the previous operational dashboard emphasis.

`experience.py` contains immutable, typed demonstration cases and presentation
functions. The cases remain separate from persisted ReportSnapshot contracts.
Four fixed examples cover low, elevated, high and undetermined illustrated
concern. Each prominently identifies authored demonstration content and cannot
be saved as a real investigation. The field guide supplies contextual education.

The URL workspace only validates address format in browser memory. It sends no
request, opens no destination and produces no phishing verdict. Standalone URL
analysis, ML training, model inference and live website scanning are not added.
No external fonts, images, scripts or new dependencies are introduced.

The presentation styles extend existing component/security hooks. Public assets
are explicitly allowlisted. Authentication, CSRF, source retention, evidence
escaping, worker isolation and the trusted host lifecycle architecture are
unchanged.

## Verification and limitations

- Aggregate regression: **327 tests passed**, all eight suites; no static errors
  or locked dependency mismatches. See the isolated regression report.
- The test harness archives audited public source into private Linux-native
  storage in the existing locked image, without network, host mounts or
  installation volumes. Existing test deadlines and assertions are unchanged.
- Earlier mounted-storage runs stalled in Python import metadata operations.
  The first isolated harness also placed source below `/tmp`, causing the
  staging security rule to correctly reject a repository ancestor. The corrected
  harness puts source in `/qa/source` and leaves `/tmp` separate. Failed reports
  are retained, not overwritten or presented as passing.
- Deployment verification passed: 63 source files match the running image,
  dependencies match the lock, database integrity is OK, foreign key errors are
  zero, and private state/operator socket permissions remain enforced.
- Native Chrome paired successfully. Desktop 1440, tablet 820 and mobile 375
  screenshots were captured for introduction, email, URL, example and field
  guide screens, without document overflow. Desktop introduction and mobile
  email screenshots were visually inspected. Remaining captures need review.
- Real email qualification is **not passing**: the first benign run timed out;
  a retry completed benign inspection with inert previews, saved report and
  mobile layout checks, then failed the suspicious case. Actual run metadata
  identifies `parser_timeout` at the existing 15-second analysis limit, partial
  coverage and skipped static analyzers. This must be resolved without increasing
  limits or suppressing partial coverage. Cause is not yet established.
- Dedicated native Chrome consumer qualification passed **27 checks**, covering
  all four explicit demonstrations, responsive layouts, invalid and valid URL
  format feedback, inert markup, no submitted-address requests/navigation or
  storage, clearing on reload and no external page requests. The harness accounts
  separately for Chrome's fixed local favicon request. Its original incorrect
  demonstration-label selector was corrected to the actual `.demo-label`.
- Full product interactions, security qualification, complete visual review and
  final browser acceptance remain open. Historical release gates continue to
  apply; this checkpoint does not certify release readiness.

## Exact next step

Diagnose the real worker parser
timeout using the preserved synthetic runs and bounded startup/processing timing
under the existing container controls. Confirm completed benign and suspicious
assessments plus QR and attachment evidence in native Windows Chrome. Then run
the existing product/security qualification, review the remaining screenshots,
refine demonstrated defects, and publish a final tested checkpoint and report.

The existing installation is running at `http://127.0.0.1:18766/pair` with image
`sha256:e7ab5d9840dfe466237255b48e145d2c40f8fd30777094ed0d5a2504e9de66df`.
Pairing credentials remain available only through the local operator CLI; none
are recorded here. Existing databases, investigation history and volumes are
preserved.

## Subsequent Product Batch 2

Keep approved API/schema v1 compatibility and separate demonstrations from real
results. Specify a standalone static URL admission/analysis adapter with explicit
evidence, coverage, uncertainty, cancellation and privacy contracts, independently
qualify it, then replace the disconnected format-only state. Do not silently add
network fetching or imply a qualified ML model. Existing dataset provenance,
evaluation, accessibility, platform and release requirements remain outstanding.
