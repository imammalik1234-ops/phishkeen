"""Consumer presentation and explicitly synthetic examples; no analysis side effects.

The demonstration contract deliberately cannot be mistaken for ReportSnapshot.
Replace it with a separately qualified adapter, not an implicit production result.
"""
from dataclasses import dataclass
from typing import Literal

from .ui import escape, icon


@dataclass(frozen=True, slots=True)
class DemoObservation:
    title: str
    explanation: str
    evidence: str


@dataclass(frozen=True, slots=True)
class DemoCase:
    slug: str
    kind: Literal['email', 'url']
    title: str
    concern: Literal['low', 'elevated', 'high', 'undetermined']
    summary: str
    source: str
    observations: tuple[DemoObservation, ...]
    next_step: str
    mode: Literal['demonstration'] = 'demonstration'


EXAMPLES = (
    DemoCase('team-update', 'email', 'An ordinary team update', 'low',
             'A routine message with no illustrated warning signs. Low concern is not a safety guarantee.',
             'From: Jamie <jamie@team.example.test>\nSubject: Thursday planning notes\n\nThe agenda is attached to our usual internal calendar. No action needed today.',
             (DemoObservation('A routine request', 'No payment or credential request is present in this synthetic excerpt.', 'No action needed today.'),),
             'If the context is unexpected, verify the sender through a channel you already trust.'),
    DemoCase('account-pressure', 'email', 'The urgent account warning', 'high',
             'An illustrated combination of an unexpected password request, time pressure and a different reply address.',
             'From: Account team <notice@accounts.example.test>\nReply-To: help@reply.example.test\nSubject: Your account closes today\n\nReply with your password in the next hour to keep your account.',
             (DemoObservation('A request for a password', 'A message asking you to send a password deserves independent verification.', 'Reply with your password'),
              DemoObservation('Pressure to act immediately', 'Urgency can discourage careful checks. This is educational context, not a claim about the current engine.', 'in the next hour'),
              DemoObservation('A different reply address', 'The reply address and apparent sender use different domains. That alone does not prove intent.', 'accounts.example.test → reply.example.test')),
             'Do not reply with credentials. Open the service through your own saved bookmark or contact its support independently.'),
    DemoCase('link-mismatch', 'url', 'A link that tells two stories', 'elevated',
             'The visible label and actual destination differ. This example demonstrates why inspecting the destination matters.',
             'Visible label: https://support.example.test\nDestination: https://account.example.test/sign-in',
             (DemoObservation('Different destination', 'The address in the message label is not the address behind the link.', 'support.example.test ≠ account.example.test'),),
             'Leave the message link unopened. Find the organization through a separately trusted address.'),
    DemoCase('missing-context', 'url', 'When there is not enough evidence', 'undetermined',
             'A plausible-looking address cannot establish who owns a site, what it serves or whether it is safe.',
             'https://portal.example.test/review',
             (DemoObservation('An address is only a starting point', 'No site was visited, ownership verified or reputation service queried.', 'Only the supplied text is available.'),),
             'Check how you received the link and verify the request independently. Treat missing evidence as uncertainty.'),
)


def example_cards():
    return '<div class="example-list">' + ''.join(
        '<a class="example-row" href="/examples/' + case.slug + '"><span class="example-kind">' + case.kind.upper()
        + '</span><span><strong>' + escape(case.title) + '</strong><small>Synthetic example · ' + case.concern.capitalize()
        + ' illustrated concern</small></span><span aria-hidden="true">↗</span></a>' for case in EXAMPLES) + '</div>'


def landing():
    return '<div class="intro-grid"><section class="intro-copy"><p class="lead">An unexpected email. A link you don’t quite trust.<br>Get the context to decide what to do next.</p><div class="scan-choice"><a class="scan-option" href="/new"><span class="option-number">01</span><div><h2>Inspect an email</h2><p>Upload the original .eml file for local static inspection.</p><span class="text-action">Choose an email <span aria-hidden="true">→</span></span></div>' + icon('new') + '</a><a class="scan-option" href="/url"><span class="option-number">02</span><div><h2>Understand a link</h2><p>Explore the URL workspace and clearly marked examples.</p><span class="text-action">Open URL workspace <span aria-hidden="true">→</span></span></div>' + icon('new') + '</a></div><p class="quiet-label">EMAIL INSPECTION AVAILABLE · URL SERVICE NOT CONNECTED</p></section><aside class="field-note"><p class="eyebrow">THE PHISHKEEN APPROACH</p><div class="inspection-illustration" aria-hidden="true"><div class="paper-envelope"><span>FROM</span><i></i><i></i><b>Look a little closer.</b><div class="lens-ring"></div></div><span class="annotation">context before conclusions</span></div><h2>Less guesswork.<br>More understanding.</h2><p>See what was observed, why it matters and what remains unknown.</p><div class="stat privacy-proof"><small>Your email stays in this local installation. Links are never opened.</small></div></aside></div><section class="how-strip" aria-label="How it works"><div><span>01 / BRING THE SOURCE</span><p>Start with the original email or explore an example.</p></div><div><span>02 / FOLLOW THE EVIDENCE</span><p>Understand observations alongside their limitations.</p></div><div><span>03 / CHOOSE YOUR NEXT STEP</span><p>Verify unexpected requests through a trusted channel.</p></div></section><section class="examples-section"><div class="section-heading"><div><p class="eyebrow">TRY IT WITHOUT YOUR DATA</p><h2>A few messages worth a second look.</h2></div><a href="/examples">Explore all examples →</a></div><p>Entirely synthetic demonstrations. These are not results from submitted content.</p>' + example_cards() + '</section>'


def email_form(settings):
    enabled = settings['preserved_evidence_retention_days'] is not None
    checkbox = (' checked' if settings['default_preserve_evidence'] else '') + ('' if enabled else ' disabled')
    return '<nav class="scan-tabs" aria-label="Scan type"><a href="/new" aria-current="page">Email inspection <span>Available</span></a><a href="/url">URL workspace <span>Demonstration</span></a></nav><div class="investigation-grid"><section class="card scan-panel"><p class="eyebrow">LOCAL EMAIL INSPECTION</p><h2>Start with the original.</h2><p>Use an exported .eml file. A screenshot or copied message leaves out evidence.</p><form id="upload-form"><div id="drop-zone" class="drop-zone"><span class="file-symbol" aria-hidden="true">↓</span><label>Email file (.eml)<input id="email-file" name="email" type="file" accept=".eml,message/rfc822" required aria-describedby="file-help file-selection"></label><p id="file-help">Choose a file or drop it here · One nonempty .eml · Maximum 4 MiB</p><p id="file-selection" role="status">No file selected</p></div><details class="preservation-options" open><summary>Choose what stays</summary><p>Original bytes are hashed. Temporary source is removed after report commitment and cleanup. Saving a report does not preserve the original email.</p><label class="check"><input id="preserve" type="checkbox"' + checkbox + '>Preserve source and derived evidence under the configured policy</label><p>' + ('Configured duration: ' + escape(settings['preserved_evidence_retention_days']) + ' days.' if enabled else 'Preservation is disabled until a duration is configured in Settings.') + '</p><a href="/settings">Review retention settings</a></details><button type="submit">Start investigation</button></form><progress id="upload-progress" aria-label="Uploading email" hidden></progress></section><aside class="scan-guide"><p class="eyebrow">BEFORE YOU BEGIN</p><h2>A careful check.<br>Not a guarantee.</h2><p>The available engine inspects MIME structure, selected sender fields, URLs, QR images and attachment bytes.</p><ul class="check-list"><li>No links are visited.</li><li>No attachment is executed.</li><li>No email HTML is rendered.</li></ul><p>Sender authenticity, intent and safety remain unverified. Coverage limits appear in the report.</p><a href="/learn">Learn what to look for →</a><div class="margin-note"><strong>Just looking around?</strong><p>Try an entirely synthetic example before using your own message.</p><a href="/examples/account-pressure">See an example report →</a></div></aside></div>'


def url_workspace():
    return '<nav class="scan-tabs" aria-label="Scan type"><a href="/new">Email inspection <span>Available</span></a><a href="/url" aria-current="page">URL workspace <span>Demonstration</span></a></nav><div class="investigation-grid"><section class="card scan-panel"><p class="demo-label">DEMONSTRATION WORKSPACE · NOT A DETECTION SERVICE</p><h2>Look at the address.<br>Leave the destination unopened.</h2><p>Standalone URL analysis is not connected. You can validate the format locally or explore a fixed synthetic example below.</p><form id="url-form"><label for="url-input">URL to examine</label><input id="url-input" type="text" inputmode="url" autocomplete="off" spellcheck="false" maxlength="4096" placeholder="https://portal.example.test/review" aria-describedby="url-help" required><p id="url-help">HTTP or HTTPS only. This field stays in browser memory. No address is fetched, submitted or stored in history.</p><button type="submit">Check URL format</button></form><section id="url-result" class="url-result" hidden aria-live="polite"><h3 id="url-result-title"></h3><p id="url-result-message"></p><dl class="metadata"><div><dt>Entered address</dt><dd id="url-entered"></dd></div><div><dt>Parsed hostname</dt><dd id="url-host"></dd></div></dl><p>Format validity is not a phishing assessment. No safety, ownership or reputation judgment has been made.</p></section></section><aside class="scan-guide"><p class="eyebrow">EXPLORE AN EXAMPLE</p><h2>What could a result explain?</h2><p>These fixed demonstrations show evidence, concern and uncertainty. They do not analyze the address you enter.</p><a class="example-row" href="/examples/link-mismatch">A misleading destination <span aria-hidden="true">↗</span></a><a class="example-row" href="/examples/missing-context">Insufficient context <span aria-hidden="true">↗</span></a><div class="margin-note"><h3>Already in an email?</h3><p>The working email engine includes bounded static URL observations within its email evidence graph.</p><a href="/new">Inspect the original email →</a></div></aside></div>'


def demo_report(case):
    return '<p class="demo-label">SYNTHETIC DEMONSTRATION · NOT AN ANALYSIS OF YOUR CONTENT</p><nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/examples">Examples</a><span>/ ' + escape(case.title) + '</span></nav><section class="demo-assessment"><div><p class="eyebrow">ILLUSTRATED CONCERN</p><h2>' + case.concern.capitalize() + '</h2><p>' + escape(case.summary) + '</p></div><aside><span>RESULT SOURCE</span><strong>Fixed teaching example</strong><p>No engine run, probability score or safety verdict.</p></aside></section><div class="investigation-grid"><section><h2>The evidence, in plain language.</h2>' + ''.join('<article class="lesson-observation"><h3>' + escape(o.title) + '</h3><p>' + escape(o.explanation) + '</p><blockquote>' + escape(o.evidence) + '</blockquote></article>' for o in case.observations) + '<section class="next-step"><p class="eyebrow">YOUR NEXT STEP</p><p>' + escape(case.next_step) + '</p></section></section><aside class="source-excerpt"><p class="eyebrow">INERT SYNTHETIC SOURCE</p><pre>' + escape(case.source) + '</pre><p>Reserved example domains only. This example is not saved in real scan history.</p><details><summary>Coverage and limitations</summary><p>This is authored demonstration data. No source was uploaded, parsed, authenticated, visited or scored. The real engine does not independently classify every teaching signal illustrated here.</p></details><a href="/new">Inspect your own email →</a></aside></div>'


def learn():
    lessons = [('Pause before responding', 'An unexpected demand for money, a password or a one-time code deserves a separate check. Pressure is a reason to slow down, not a verdict by itself.'), ('Read the destination', 'The visible label and the actual destination can differ. A familiar name or HTTPS connection does not establish ownership, intent or safety.'), ('Verify through another channel', 'Use a saved bookmark, an official app or a contact you already trust. Avoid the contact details supplied by the suspicious message.'), ('Keep uncertainty visible', 'A completed scan means the selected inspection finished. It does not mean every attachment, sender claim or destination was verified.'), ('Keep the original', 'An exported email retains structure and headers that screenshots omit. Preserve source only when you need it, under a finite retention policy.'), ('If you already interacted', 'Stop the interaction. If credentials were shared, change them through the genuine service and contact its support or your organization’s security team.')]
    return '<p class="lead">A practical field guide for the moment something feels off.</p><div class="lesson-grid">' + ''.join('<article><span class="lesson-number">' + str(index).zfill(2) + '</span><h2>' + title + '</h2><p>' + text + '</p></article>' for index, (title, text) in enumerate(lessons, 1)) + '</div><section class="next-step"><h2>Put the ideas into context.</h2><p>Explore a synthetic message, then return to the evidence.</p><a class="button" href="/examples">Explore examples</a></section>'
