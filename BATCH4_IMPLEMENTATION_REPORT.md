# Batch 4 — Professional product design and analyst experience

17 December 2026. Implementation and bounded development qualification are complete;
the application is ready for owner review.
Batch 3 was accepted for progression. Batch 4 owner review is still required.
Batch 5 has not started.

## Result

PhishKeen now has a cohesive original identity, local SVG mark/favicon, blue/navy
design system, collapsible sidebar, responsive navigation and contextual headers.
The existing FastAPI server-rendered architecture remains in place.

The analyst workflow includes actual-data overview counts and assessment
distribution, guided .eml selection/drop/validation and preservation controls,
actual lifecycle progress and cancellation, prioritized evidence-linked findings,
message/header observations, URL/QR/attachment intelligence, coverage and
uncertainty, recommendations, structured evidence/provenance navigation, searchable
and filtered history, pagination, exact snapshot export, preserved-source
reanalysis, accessible deletion confirmation, retention settings and browser
disconnection. Detailed records remain available without dominating the primary
assessment view.

The initial audit found an unstructured horizontal shell, technical identifiers
as primary history labels, no search/filter/pagination interface, little message
context, raw JSON as the primary coverage/provenance presentation, and insufficient
interaction feedback. These were addressed in implementation. Native browser
verification additionally found and corrected two accessibility defects: a
collapsed toggle lost its accessible name, and Chrome's native dialog focus cycle
could leave the page. Failed verification reports are preserved.

## Design and component documentation

- [Approved requirements](docs/implementation/batch4-requirements.md)
- [Design system, page inventory and component behavior](docs/implementation/product-design.md)
- [Accessibility review and measured contrast](reports/batch4/accessibility-review.md)
- [Chronological verification inventory, including failures](reports/batch4/README.md)
- [Outstanding professional release gates](docs/implementation/release-qualification.md)

## Verification

Qualified image:
`sha256:b98ccfef03dc9e7a4605b1689c9da07fa574b06b05486e0f84c00cc50811837f`.

| Evidence | Result |
|---|---|
| [Complete regression](reports/batch4/acceptance-regression.json) | 322 tests passed; no syntax or dependency-lock errors |
| [Native product acceptance](reports/batch4/product-browser-focus-corrected.json) | All 45 checks passed; 14 desktop/mobile/tablet captures; zero external requests or JavaScript errors |
| [Native analysis acceptance](reports/batch4/analysis-browser-review.json) | Benign, suspicious, QR and executable cases passed on the review image; unchanged historical snapshot, inert evidence and 375px layouts |
| [Effective container controls](reports/batch4/container-qualified.json) | App/worker no-IP sockets, read-only roots, zero capabilities, seccomp, no new privileges, cgroups, mount isolation, loopback ingress, complete/partial workflows, SQLite integrity and zero temporary objects |
| [Security scenarios](reports/batch4/security-qualified.json) | Eight controller/worker/preservation scenarios passed; [original settings restored](reports/batch4/security-retention-restored.json) |
| [Deployment identity](reports/batch4/deployment-focus-corrected.json) | 60 running files and exact dependencies matched; state 0700, operator socket 0600, logs disabled, SQLite/FK integrity passed |
| [Final readiness](reports/batch4/final-readiness.json) | Fresh running application, unissued pairing credential, no orphan workers, nine saved/historical snapshots unchanged, prior backup volume preserved |

Native headed Windows Chrome uses its sandbox against the existing installation,
not a disposable replacement installation. Synthetic fixtures exercise benign,
suspicious, QR and executable attachment reports; expected concern and completeness
are checked separately. Historical Batch 2 snapshot identity is checked unchanged.

The product driver covers pairing/error recovery, keyboard skip/focus, shell and
navigation, validation/drop/upload, real lifecycle progress, settings restoration,
report content, export equality, saved status, search/filter empty state, 375px
mobile pages, 820px tablet upload, reduced motion, preserved-source reanalysis,
deletion cancellation/confirmation and actual cancellation. Browser request and
JavaScript error counters must remain zero. Credentials and form traces are never
written to reports.

The container qualifier exposed a synchronization defect: worker removal can precede
fallback report commit and reconciliation. Two unchanged attempts hit the immediate
cleanup probe; subsequent read-only inspection showed zero residue. The qualifier
now awaits post-commit cleanup with a ten-second deadline. Its existing exact-zero
and SQLite-integrity assertions remain unchanged. The actual run observed one
temporary object initially, then zero after 1.841 seconds. Three regression tests
verify transient objects must reach zero, persistent objects fail and corrupt
databases fail. See the [preserved failure](reports/batch4/container-initial-failure.json)
and [ordering investigation](reports/batch4/container-cleanup-investigation.json).
Backend cleanup behavior and security boundaries were not changed.

## Security and data preservation

Three-container operation plus the trusted host controller is unchanged. Containers
receive no Docker API access. Pairing, cookies, CSRF, code expiry/consumption,
session expiry and revocation retain their existing controls. Email HTML and
suspicious destinations remain escaped, inert text; binaries remain metadata-only.
No remote resources, URL navigation, enrichment or attachment execution were added.
New summaries also reject invalid UTF-8 rather than silently replacing evidence.

Original-source preservation is explicit and separate from saving a report.
Reanalysis creates a new run without changing old snapshots. Test retention edits
are restored; destructive browser checks target only their own synthetic input.
Existing datasets, investigation history, historical test results, state volumes
and the pre-Batch-3 backup remain preserved. No main merge or public deployment.

## Owner review and screenshots

The local application URL is **http://127.0.0.1:18766**. Use that exact address;
the host/origin guard intentionally does not accept arbitrary aliases.

Screenshots contain synthetic workflows or identifier-only activity. They remain
local ignored artifacts to preserve the text-only staged-content audit boundary:

- Desktop: `.runtime/batch4-review-overview-desktop.png`,
  `.runtime/batch4-review-report-desktop.png`, `.runtime/batch4-review-new-desktop.png`
- Mobile: `.runtime/batch4-review-overview-mobile.png`,
  `.runtime/batch4-review-report-mobile.png`, `.runtime/batch4-review-pair-mobile.png`
- Tablet: `.runtime/batch4-review-new-tablet.png`
- Additional pairing, settings, filter-empty and progress captures are listed in
  the selected native product report.

From PowerShell in this checkout, if the application is stopped:

```powershell
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B tools/phishkeen.py start
```

Open `/pair`, then obtain a current one-use code when ready:

```powershell
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B tools/phishkeen.py pair-code
```

Paste only that code and select **Connect browser**. Codes expire ten minutes
after issuance. Reload `/pair` if the page is older than five minutes or the
application restarted. Repeated CLI retrieval obtains a usable current code;
application restart is not required. Never paste credentials into an issue/report.

Saved synthetic examples from the final-image Chrome run:

| Example | Concern / completeness outcome | Saved report |
|---|---|---|
| benign | `none_detected` / `completed` | [Open investigation](http://127.0.0.1:18766/runs/run_d387b46a-fe2d-4419-9c8c-2a60fb4db0f7/report) |
| suspicious | `elevated` / `completed` | [Open investigation](http://127.0.0.1:18766/runs/run_83ba9592-8e4d-42b1-8c27-dac04d709c56/report) |
| qr | `elevated` / `completed` | [Open investigation](http://127.0.0.1:18766/runs/run_dbb7ee7e-7d14-47bb-9947-bdf3006daf68/report) |
| executable | `elevated` / `partial` | [Open investigation](http://127.0.0.1:18766/runs/run_bcc1c397-789a-4cf6-b036-bbeac5f5bf64/report) |

The harmless local inputs `.runtime/demo-inputs/{benign,suspicious,qr}.eml` are
available for manual upload. `none_detected` means no concern-bearing rule matched
within completed selected inspections; it does not establish safety. The workspace
also contains retained synthetic qualification investigations.

To stop safely while retaining databases and volumes:

```powershell
wsl.exe -d Ubuntu --cd /mnt/c/Users/imamm/Documents/GitHub/PhishKeen -- .venv/app/bin/python -B tools/phishkeen.py stop
```

`start` uses the built immutable image; it does not rebuild. For source changes,
stop, run the same command with `build`, then run `start`. Never remove/prune state
volumes as part of this workflow.

## Limits and remaining gates

Search covers investigation/run identifiers, not an index of private email bodies
or subjects. Overview statistics describe currently retained investigations, not
all-time events or effectiveness. Missing retained descriptor/evidence bytes are
explicitly unavailable; the immutable snapshot is preserved. Intelligence reflects
only implemented bounded static inspections, not inferred intent or verified sender
authenticity. No ML, external intelligence or numeric risk score was introduced.

Accessibility targets WCAG 2.2 AA; sampled computed text contrasts are 5.17–8.20:1.
This is not certification. Independent screen-reader review, complete component
state/contrast/zoom/forced-color coverage, additional browsers and analyst studies
remain required. Independent detection evaluation, separate-device network refusal,
physical power-loss, restore/upgrade/rollback drills, resource-pressure/capacity,
security/supply-chain review, signing/installer and release support gates remain
open in the ledger. Disk I/O throttling remains unavailable.

## Checkpoints

- `81e4385508dc9045159667ecbeaf67cc51b4dc4f` —
  `feat(ui): establish analyst workspace and evidence design system`.
  317 regression tests passed, staged audit clean, normal push and remote SHA
  verified. [Remote CI passed](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49845248488).
- `a5ff64dc46138fabc35d02dcc75039218eb04ae9` —
  `fix(ui): qualify analyst workflows and keyboard focus reliability`.
  319 regression tests and 45 native Chrome product checks passed; staged audit
  clean, normal push and remote SHA verified.
  [Remote CI passed](https://github.com/imammalik1234-ops/phishkeen/actions/runs/49848770557).
- The final evidence/documentation checkpoint is identifiable from Git history and
  the completion response. No history rewrite or force push.
