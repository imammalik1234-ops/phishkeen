# Batch 4 — Professional product design and analyst experience

17 December 2026. Implementation is complete; final qualification is in progress.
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

Final result selection will be recorded after container/security qualification.
Current complete regression: 319 tests passed, no syntax or dependency-lock errors.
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
- Subsequent tested product qualification and final review checkpoints are recorded
  in Git history and the completion report. No history rewrite or force push.
