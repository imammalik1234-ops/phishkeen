# Batch 4 verification evidence

This directory preserves chronological results, including failed attempts.
An early passing report does not supersede later failures. The final implementation
report identifies the accepted result for each qualification category.

- `regression-initial.json`: 317 passing tests before report inventory refinements.
- `regression-design-system.json`: retained failure in a new test fixture missing
  its graph; corrected without changing the assertion or production contract.
- `regression-checkpoint.json`: 317 passing tests after the fixture and sidebar
  accessible-name correction, with no static or dependency-lock errors.
- `analysis-browser-initial.json`: native headed Windows Chrome; benign,
  suspicious, QR and executable cases passed, including evidence links, inert
  previews, saving, mobile overflow and the historical Batch 2 snapshot identity.
- `product-browser-initial.json`: found the collapsed sidebar toggle lost its
  accessible name. Corrected by maintaining an explicit accessible label.
- `product-browser-corrected.json`: further product workflow attempt; navigation,
  validation, snapshot export, saving and history search passed. A filter-stage
  timeout was under investigation at the first checkpoint. Inspection showed the
  implicit label text included option text, while the combobox exposed its correct
  accessible name. The driver now uses that role/name; assertions are unchanged.
- `product-browser-filter-locator.json`: 38 product checks passed.
- `product-browser-final.json`: 43 extended checks passed on the refinement image,
  including actual cancellation, tablet layout and computed text-contrast samples.
- `final-regression.json`: 318 tests passed before the final strict-text summary test.
- `qualified-regression.json`: 319 tests passed after final evidence refinements.
- `deployment-verified.json`: earlier refinement image identity/integrity evidence.
- `deployment-qualified.json`: final image, 60 files and exact dependencies matched;
  private modes, logging controls and SQLite integrity checks passed.
- `analysis-browser-qualified.json`: all four existing native Chrome analysis
  cases passed on the final image; prior screenshot captures use separate namespaces.
- `product-browser-qualified.json`: preserved explicit keyboard-focus failure.
  Chrome allowed focus to leave the native dialog while cycling past the last
  action. An explicit Tab/Shift+Tab wrap corrects this; the same assertions are
  rerun in the subsequent product qualification report.

Final product, aggregate and security/runtime reports are identified in
`BATCH4_IMPLEMENTATION_REPORT.md` at the repository root. Earlier passing results
do not represent a release certification.

All runtime/browser fixtures are synthetic. Reports contain no pairing values,
tokens, raw email bytes or private message content. Screenshot files are local,
ignored artifacts under `.runtime/`; do not stage investigation evidence.
