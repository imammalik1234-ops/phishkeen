# PHISHKEEN — BATCH 4
## Professional Product Design and Analyst Experience

### Objective

Transform the existing PhishKeen application into a cohesive, premium, professional cybersecurity investigation product.

Batch 3 has been accepted for progression. Outstanding manual acceptance and release qualification requirements remain documented.

Preserve all implemented backend functionality, security controls, evidence integrity and architectural decisions.

### 1. Existing application audit

Inspect the current frontend, routes, templates, components, investigation contracts and actual analyzer outputs.

Identify usability problems, inconsistent visual patterns, accessibility issues and information hierarchy weaknesses.

Proceed into implementation rather than stopping at an audit report.

### 2. Visual identity and design system

Establish a distinctive PhishKeen visual identity.

Design direction:

- Premium, minimal enterprise cybersecurity SaaS.
- Vivid primary blue: #2563EB.
- Deep navy: #101C30.
- Neutral canvas: #F5F7FA.
- Selective coral accents: #FF6B61.
- Semantic colors reserved for meaningful assessment and system states.
- Consistent typography, spacing, icons, borders and component behavior.
- Strong visual hierarchy and generous whitespace.
- Restrained, purposeful motion.
- Responsive desktop, tablet and mobile layouts.

Develop a coherent logo treatment, favicon and application branding using original design assets.

Avoid generic hacker imagery, excessive gradients, glassmorphism, decorative statistics and unnecessary visual complexity.

### 3. Application shell

Implement a consistent application shell with:

- Persistent collapsible sidebar.
- Contextual page header.
- Breadcrumbs where useful.
- Clear primary actions.
- Accessible navigation.
- Responsive mobile navigation.
- Consistent loading, empty, error and success states.

Preserve the existing server-rendered architecture. Do not introduce a React rewrite.

### 4. Pairing experience

Redesign the secure browser pairing page.

Include clear connection instructions, validation feedback, expiry guidance and actionable recovery messages.

Do not weaken authentication, CSRF, session management or pairing-code protections.

### 5. Overview dashboard

Create a meaningful analyst overview using actual application data.

Include investigation activity, recent investigations, assessment distribution, processing outcomes and relevant runtime status.

Do not fabricate statistics, threat trends, accuracy metrics or external intelligence.

Handle empty installations professionally.

### 6. New investigation workflow

Create a guided email investigation experience.

Include:

- Accessible file selection and drag-and-drop.
- File validation.
- Clear input limits.
- Explicit source-preservation controls.
- Analysis progress based on actual lifecycle states.
- Cancellation.
- Useful failure and recovery messages.

Do not simulate progress percentages.

### 7. Investigation workspace

Make this the strongest part of the application.

Present:

- Assessment and investigation status.
- Email metadata.
- Prioritized findings.
- Sender and header intelligence.
- URL intelligence.
- QR analysis.
- Attachment inspection.
- Social engineering indicators where implemented.
- Evidence relationships.
- Analyzer coverage.
- Uncertainty and limitations.
- Analyst recommendations.

Use progressive disclosure so analysts can inspect technical details without overwhelming the primary view.

Keep threat concern separate from analysis completeness.

### 8. Evidence explorer

Provide intuitive navigation between findings and supporting evidence.

Support structured metadata, original and normalized representations, MIME relationships, hashes and evidence provenance.

All suspicious content must remain inert.

Never introduce clickable suspicious destinations, active email HTML, remote image loading or unsafe attachment previews.

### 9. Investigation history and reports

Improve:

- Search and filtering.
- Sorting and pagination where needed.
- Human-readable timestamps.
- Assessment and lifecycle indicators.
- Saved-report management.
- Export.
- Reanalysis.
- Deletion confirmations.
- Retention visibility.

Preserve immutable historical report snapshots and existing version compatibility.

### 10. Settings and diagnostics

Design clear settings and diagnostics experiences for:

- Source preservation.
- Report retention.
- Privacy.
- Session management.
- Runtime health.
- Analyzer availability.
- Supported formats and limitations.

Only expose controls that are actually implemented.

### 11. Motion and accessibility

Implement restrained transitions, navigation feedback, loading states and meaningful interaction animations.

Respect reduced-motion preferences.

Verify keyboard navigation, focus management, contrast, screen-reader labels, responsive layouts and accessible dialogs.

Target WCAG 2.2 AA requirements without claiming formal compliance unless adequately verified.

### 12. Verification

Run the full existing regression suite.

Add frontend and browser tests covering:

- Pairing.
- Navigation.
- Email upload.
- Investigation progress.
- Benign, suspicious and QR investigations.
- Evidence navigation.
- History and filtering.
- Settings.
- Report export.
- Error and empty states.
- Mobile layouts.
- Keyboard accessibility.
- Untrusted content rendering.
- Network isolation.

Capture desktop and mobile screenshots for owner review.

Do not remove or weaken existing tests to accommodate the redesign.

### 13. Git and recovery

Maintain the approved regular checkpoint policy.

Commit and push coherent tested milestones throughout implementation. Audit staged files and verify remote SHAs.

Preserve investigation data and Docker volumes.

Do not merge into main or deploy publicly.

### Deliverables

Provide:

- Completed frontend implementation.
- Design system documentation.
- Page and component inventory.
- Desktop and mobile screenshots.
- Accessibility verification.
- Browser and regression test results.
- Security regression results.
- Git checkpoint inventory.
- Outstanding limitations.
- Exact startup instructions.

Leave the application running for owner review.

### Out of scope

- Machine learning training.
- External threat intelligence integration.
- Cloud deployment.
- Multi-user architecture.
- Dynamic malware execution.
- Unapproved backend architectural changes.

Proceed continuously with implementation. Request owner input only for material decisions. Do not begin Batch 5 without approval.