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
  timeout remains under investigation at the first checkpoint.

All runtime/browser fixtures are synthetic. Reports contain no pairing values,
tokens, raw email bytes or private message content. Screenshot files are local,
ignored artifacts under `.runtime/`; do not stage investigation evidence.
