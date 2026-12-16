# PhishKeen product design

Batch 4 implements the [approved product brief](batch4-requirements.md) in the
existing server-rendered FastAPI application. Batch 3 is accepted for progression;
the [release qualification ledger](release-qualification.md) remains authoritative
for outstanding release requirements. Batch 5 requires owner approval.

## Design principles

Lead with observations and their limits. Keep concern separate from inspection
completeness. Preserve provenance without requiring analysts to read JSON first.
Never make absence of findings look like a safety certification. Show real retained
records and actual lifecycle states; no simulated progress, probability scores,
accuracy claims or fabricated activity.

The original PhishKeen mark combines a monoline P with an inspection lens and a
small coral terminal. It is code-native SVG, bundled locally and used as both the
brand mark and favicon. No remote fonts, image libraries, analytics or CDN assets
are loaded. The system font stack uses Segoe UI on Windows, with local fallbacks.

## Tokens and components

| Token | Value / purpose |
|---|---|
| Primary | `#2563EB`: primary actions, active navigation and focus |
| Navy | `#101C30`: persistent navigation, pairing panel, runtime panel |
| Canvas | `#F5F7FA`: restrained neutral workspace |
| Coral | `#FF6B61`: small brand detail; no arbitrary risk meaning |
| Text | `#17243A`; supporting text `#586579` |
| Borders | `#DCE2EB`; interactive fields `#7B899F` |
| Semantic states | Amber for elevated/partial, red for high/failed/interrupted, green for completed execution only; no green safe-message classification |
| Spacing | 4/8/12/16/20/24/32/40/56px rhythm |
| Radius | 6–8px controls; 10–12px cards |
| Type | 15px base, 32px desktop page heading, 21px section heading; supporting labels are secondary |
| Motion | Short navigation and hover transitions; disabled under `prefers-reduced-motion` |

Shared components: brand, skip link, sidebar disclosure, current-page navigation,
context header, page heading and primary action, bounded-width cards, statistic
cards, semantic badges with text, structured metadata lists, filter forms,
scroll-contained tables, pagination, details/summary disclosures, feedback live
region, actual-state lifecycle list, file drop zone, and native modal dialog.

The sidebar collapses on desktop; its non-sensitive preference is stored locally.
Mobile navigation is a disclosure, not a modal. Closed mobile navigation is inert
and excluded from keyboard access. Escape closes it and restores focus to Menu.
Native deletion dialogs trap focus, start on the safe action, close on Escape and
restore focus to the trigger. Every navigation icon retains an accessible name
when its visual label is collapsed. Keyboard users can skip to the main landmark.

## Page inventory

| Route | Purpose and components |
|---|---|
| `/pair` | Separate branded secure-connection shell, live CLI instructions, code field, expiry/recovery guidance, diagnostic feedback |
| `/` | Actual retained investigation counts, current-run concern distribution, processing outcomes, runtime status and recent activity; all-investigation filtering via `?view=all` |
| `/new` | File picker/drop target, validation, explicit source policy, actual indeterminate upload and supported-scope guidance |
| `/runs/{id}` | Polled application-owned lifecycle, cancellation and failure recovery; no percentage simulation |
| `/runs/{id}/report` | Concern/completeness, prioritized findings, header observations, grouped analyzer intelligence, input identity, coverage, uncertainty, recommendations, evidence graph and frozen manifest |
| `/runs/{id}/mime` | Compatible report/evidence workspace for existing links |
| `/runs/{id}/evidence/{id}` | Structured identity and hash, provenance disclosure, bounded inert preview, parent and derived-child navigation |
| `/history` | Saved reports, ID search, concern/lifecycle filters, deterministic order, 20-record pagination and human-readable UTC timestamps |
| `/settings` | Implemented retention controls, privacy, limits and browser disconnection |
| `/diagnostics` | Worker availability, bounded content-free diagnostic records, analyzer versions and explicit qualification limits |
| `/runs/{id}/export` | Exact immutable JSON download; no report reconstruction |

Search covers investigation/run identifiers, not private email content. This is
intentional: the existing investigation contract does not contain an indexed
subject or filename, and temporary source may already be gone. Overview counts
are current retained investigations, not all-time events. Older run snapshots
remain accessible from run history; a missing/expired report gets a recovery view.

## Evidence and security boundaries

All email-derived values are escaped, including visible representations of control
and bidirectional formatting characters. Suspicious destinations appear only as
inert text; links are restricted to internal evidence/navigation/export routes.
Headers are labeled message claims. Imported authentication results do not verify
authenticity. Binary content is metadata-only: no HTML, raster or attachment preview.

Header and attachment inventories come from integrity-checked live descriptor
objects. Missing retained bytes produce an explicit unavailable state, never a
fabricated observation. URL/QR summaries are bounded, with links to the complete
evidence view. Coverage records and immutable manifests remain available through
progressive disclosure. Original byte and snapshot hashes retain their meanings.

Authentication, bootstrap nonce lifetime, CSRF validation, single-use code
semantics, session limits, network isolation, retention, schema versions and
analysis authority are unchanged. Reanalysis uses the existing authenticated API
and preserves historical snapshots. Destructive confirmation calls the existing
deletion API; source preservation remains separate from saving reports.

## Verification and limits

The acceptance driver `tools/qualify_product_windows.py` uses native headed Windows
Chrome against the existing installation. It records only check results and local
screenshot paths, never codes, tokens, form traces or private message content.
Synthetic retained-source tests restore settings and delete only their own test
investigation. Existing analysis/browser tests remain unchanged and mandatory.

Desktop/mobile screenshots stay in ignored `.runtime/batch4-*.png`, preserving the
repository's text-only checkpoint audit boundary. Test reports are committed under
`reports/batch4/`. Screenshots can be regenerated without exposing pairing fields
or private evidence in a repository backup.

WCAG 2.2 AA is a target, not a certification. Automated/keyboard checks cover a
bounded Chrome workflow; independent screen-reader assessment, browser/platform
matrix, user studies and remaining release gates are still required.
