# Batch 4 accessibility review

Target: WCAG 2.2 AA. This is a bounded development review, not a compliance claim.
See the native Chrome product result selected in the final implementation report
for the exact application image and executable check inventory.

## Verified behavior

- Native headed Windows Chrome with sandbox enabled, local installation.
- Keyboard-accessible skip link moves focus to the main landmark.
- One contextual page heading, labeled navigation, current-page state and named
  controls. Sidebar links retain accessible names when visually collapsed.
- Desktop sidebar collapse/expand is operable; mobile closed navigation is inert.
  Mobile Escape closes the disclosure and returns focus to Menu.
- Password field, file picker, settings controls and filters have native labels.
  Select controls expose their correct combobox role and accessible name.
- Error feedback is text, not color alone, with a polite live region and focus
  after errors. Diagnostic IDs provide a support reference without request data.
- Native deletion dialog starts on Keep investigation, wraps Tab/Shift+Tab between
  its actions, closes on Escape and restores trigger focus. Cancel
  leaves the investigation accessible; confirmed deletion affects the tool's own
  synthetic investigation only.
- Reduced-motion media query disables transitions and animations. Actual states
  replace simulated progress percentages.
- No document overflow on representative 375px mobile pages; wide evidence/history
  tables scroll within their own container. The upload page also fits an 820px
  tablet viewport. Desktop acceptance uses 1440×1000.
- All suspicious content remains escaped text or metadata-only binary evidence;
  display controls are exposed rather than allowed to reorder evidence text.

## Sampled computed text contrast

These ratios were calculated from Chrome's actual computed foreground and nearest
opaque background, not screenshots or assumed CSS tokens. A passing sample is
not a full audit of every component/state.

| Element | Ratio |
|---|---:|
| Page eyebrow | 5.51:1 |
| Statistic supporting text | 5.91:1 |
| Active sidebar link | 5.17:1 |
| Brand descriptor | 8.20:1 |
| Primary action | 5.17:1 |

Visible focus rings, labels, text-bearing state badges, minimum control heights
and reduced-motion styles are defined in the local CSS. Decorative icons have
`aria-hidden`; the mark has an empty alt beside the visible product name.

## Remaining qualification

Independent NVDA/JAWS/VoiceOver assessment, full contrast/state coverage, high
contrast/forced-colors, zoom/reflow beyond the tested viewports, touch assistive
technology, broader browser/platform coverage and analyst user studies remain
open. The focus-cycle correction does not replace testing those supported platforms.
Historical release gates in the qualification ledger remain open.
