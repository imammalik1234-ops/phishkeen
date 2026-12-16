"""Escaped server-rendered product pages. Email HTML is always inert text."""
import html
import json
import unicodedata
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlencode

from phishkeen_contracts.validation import ContractError, identifier, load_json, require, validate


def escape(value):
    text = ''.join(('\\u%04x' % ord(c)) if unicodedata.category(c) in {'Cc', 'Cf'} and c not in '\n\t' else c for c in str(value))
    return html.escape(text, quote=True)


def evidence_preview(representation, raw):
    """Never dispatch an image/HTML renderer based on untrusted representation."""
    if representation in {"parsed_message", "mime_part"}:
        value = load_json(raw, maximum=524288)
        text = json.dumps(value, indent=2, ensure_ascii=True)
        title = "Inert descriptor text"
    elif representation in {"decoded_text", "extracted_url", "normalized_domain", "qr_payload"}:
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeError:
            return '<p class="notice">This representation is not valid UTF-8. Inspect its recorded byte identity.</p>'
        # Expose display controls rather than letting them reorder evidence text.
        text = ''.join(('\\u%04x' % ord(c)) if unicodedata.category(c) in {"Cc", "Cf"} and c not in '\n\t' else c for c in text)
        title = "Inert evidence text"
    else:
        return '<p>Binary evidence retained: ' + str(len(raw)) + ' bytes. This view does not render or execute binary content; inspect the recorded SHA-256 and provenance above.</p>'
    truncated = len(text) > 8192
    return '<section class="card"><h2>' + title + '</h2><pre>' + escape(text[:8192]) + '</pre>' \
        + ('<p>Preview limited to 8,192 characters. Stored evidence is unchanged.</p>' if truncated else '') + '</section>'


def icon(name):
    paths = {"overview": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
             "new": '<path d="M12 5v14M5 12h14"/>', "history": '<path d="M3 12a9 9 0 1 0 3-7M3 3v6h6M12 7v5l3 2"/>',
             "settings": '<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3"/><circle cx="15" cy="17" r="3"/>',
             "diagnostics": '<path d="M2 12h5l3-8 4 16 3-8h5"/>', "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>'}
    return '<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">' + paths[name] + '</svg>'


def human(value):
    return str(value).replace('_', ' ').capitalize()


def timestamp(value):
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)
        return '<time datetime="' + escape(value) + '">' + escape(dt.strftime('%d %b %Y · %H:%M UTC')) + '</time>'
    except (ValueError, AttributeError):
        return escape(value or 'Not recorded')


def badge(value):
    kind = value if value in {'high', 'elevated', 'low', 'none_detected', 'completed', 'partial', 'failed', 'cancelled', 'interrupted'} else 'neutral'
    return '<span class="badge ' + kind + '">' + escape(human(value)) + '</span>'


def document(title, body, csrf="", *, active="", pairing=False):
    nav = ''.join('<a href="' + href + '" aria-label="' + label + '"' + (' aria-current="page"' if active == key else '') + '>' + icon(key)
                  + '<span>' + label + '</span></a>' for key, href, label in [('overview', '/', 'Overview'), ('new', '/new', 'New investigation'),
                  ('history', '/history', 'Saved reports'), ('settings', '/settings', 'Settings'), ('diagnostics', '/diagnostics', 'Diagnostics')])
    brand = '<a class="brand" href="' + ('/pair' if pairing else '/') + '"><img src="/assets/mark.svg" width="34" height="34" alt=""><span>PhishKeen<small>EMAIL INVESTIGATIONS</small></span></a>'
    shell = ('<aside class="pair-brand">' + brand + '<p class="pair-statement">A clearer view.<br>A more considered response.</p><p>Inspect email evidence locally.<br>Keep uncertainty in view.</p><span class="offline-label">OFFLINE BY DESIGN</span></aside>' if pairing else
             '<aside id="sidebar" class="sidebar">' + brand + '<p class="nav-label">WORKSPACE</p><nav aria-label="Main">' + nav + '</nav><div class="sidebar-bottom"><span class="offline-label">LOCAL WORKSPACE</span><p>No external enrichment</p><button class="nav-toggle secondary" aria-controls="sidebar" aria-expanded="true">' + icon('menu') + '<span>Collapse sidebar</span></button></div></aside>')
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' \
        + '<meta name="csrf" content="' + escape(csrf) + '"><title>' + escape(title) + ' · PhishKeen</title><link rel="icon" type="image/svg+xml" href="/assets/mark.svg">' \
        + '<link rel="stylesheet" href="/assets/app.css"><script src="/assets/app.js" defer></script></head><body' + (' class="pairing"' if pairing else '') + '>' \
        + '<a class="skip-link" href="#main">Skip to content</a>' + shell + '<div class="workspace"><header class="topbar">' \
        + ('' if pairing else '<button class="nav-toggle secondary mobile-menu" aria-controls="sidebar" aria-expanded="false">' + icon('menu') + '<span>Menu</span></button>') \
        + '<span>Workspace <span aria-hidden="true">/</span> ' + escape(title) + '</span><span class="local-status">Local · Private</span></header>' \
        + '<main id="main" tabindex="-1"><div class="page-heading"><div><p class="eyebrow">' + ('SECURE CONNECTION' if pairing else 'PHISHKEEN / ANALYST WORKSPACE') + '</p><h1>' + escape(title) + '</h1></div>' \
        + ('' if pairing or active == 'new' else '<a class="button" href="/new">' + icon('new') + 'New investigation</a>') + '</div>' \
        + '<p id="feedback" role="status" aria-live="polite" tabindex="-1"></p>' + body \
        + '<p class="safety-note">Offline static inspection reports evidence and limitations. Absence of indicators does not establish safety. Review the selected scope and coverage in each report.</p></main>' \
        + '<footer>Private local workspace <span>Development release · Qualification pending</span></footer></div></body></html>'


def investigation_rows(store, *, saved_only=False):
    rows = []
    for item in store.history(saved_only=saved_only):
        run = store.run(item['current_run_id'])
        report = None
        if run['assessment_id']:
            try: report = store.report(run['id'])
            except ContractError: pass
        rows.append({**item, 'run': run, 'report': bool(report), 'concern': report['assessment']['concern'] if report else 'undetermined'})
    return rows


def listings(store, *, saved_only=False, query=None, recent=False):
    items = investigation_rows(store, saved_only=saved_only)
    if not items: return '<section class="card"><h2>No investigations yet</h2><p>Start with a local .eml file.</p><a class="button" href="/new">New investigation</a></section>'
    query = query or {}
    search, concern, state = (query.get(k, '')[:160] for k in ('q', 'concern', 'state'))
    items = [i for i in items if search.casefold() in (i['id'] + ' ' + i['current_run_id']).casefold() and (not concern or i['concern'] == concern) and (not state or i['status'] == state)]
    oldest = query.get('sort') == 'oldest'
    items.sort(key=lambda i: (i['created_at'], i['id']), reverse=not oldest)
    try: page = min(1000, max(1, int(query.get('page', 1))))
    except (TypeError, ValueError): page = 1
    count, size = len(items), 6 if recent else 20
    page = min(page, max(1, (count + size - 1) // size))
    controls = ''
    if not recent:
        controls = '<form class="filters" method="get"><label>Search IDs<input type="search" name="q" value="' + escape(search) + '" placeholder="Investigation or run ID"></label>'
        for name, label, values in [('concern', 'Concern', ['high','elevated','low','none_detected','undetermined']), ('state', 'Lifecycle', ['completed','partial','failed','cancelled','interrupted','awaiting_input','receiving','queued','running','finalizing','cancelling'])]:
            controls += '<label>' + label + '<select name="' + name + '"><option value="">All</option>' + ''.join('<option value="' + v + '"' + (' selected' if query.get(name) == v else '') + '>' + human(v) + '</option>' for v in values) + '</select></label>'
        controls += '<label>Order<select name="sort"><option value="newest">Newest first</option><option value="oldest"' + (' selected' if oldest else '') + '>Oldest first</option></select></label><button class="secondary">Apply filters</button><a href="' + ('/history' if saved_only else '/?view=all') + '">Clear</a></form>'
    rows = []
    for item in items[(page-1)*size:page*size]:
        rows.append('<tr><td><a class="row-title" href="/runs/' + escape(item['current_run_id']) + ('/report' if item['report'] else '') + '">Investigation ' + escape(item['id'][-8:]) + '</a><small class="mono">' + escape(item['id']) + '</small></td><td>'
                    + timestamp(item['created_at']) + '</td><td>' + badge(item['concern']) + '</td><td>' + badge(item['status']) + '</td><td>'
                    + ('Preserved by request' if item['preserve_evidence'] else 'Temporary source') + '</td></tr>')
    pagination = '<div class="pagination"><span>' + str(count) + ' matching investigations · Page ' + str(page) + '</span>'
    for num, label in [(page-1, 'Previous'), (page+1, 'Next')]:
        if 1 <= num <= (count+size-1)//size:
            pagination += '<a href="?' + escape(urlencode({**dict(query), 'page': num})) + '">' + label + '</a>'
    return controls + '<div class="table-wrap"><table><caption>' + ('Recent investigations' if recent else 'Investigations') + '</caption><thead><tr><th>Investigation</th><th>Created</th><th>Concern</th><th>Lifecycle</th><th>Source policy</th></tr></thead><tbody>' + (''.join(rows) or '<tr><td colspan="5">No investigations match these filters. Clear filters to see your work.</td></tr>') + '</tbody></table></div>' + pagination + '</div>'


class UI:
    def __init__(self, manager):
        self.manager, self.store = manager, manager.store

    def descriptors(self, report):
        values = []
        for node in report['graph']['evidence']:
            if node['representation'] not in {'parsed_message', 'mime_part'}: continue
            try:
                raw = self.store.read_object(self.store.live_object(node['object_id']))
                values.append((node, load_json(raw, maximum=524288)))
            except (ContractError, OSError): pass
        return values

    def metadata(self, report, run_id):
        descriptors = self.descriptors(report)
        headers = next((d.get('headers', []) for n, d in descriptors if d.get('headers')), [])
        body = '<section class="card" id="message"><p class="eyebrow">OBSERVED MESSAGE / ANALYZER-REPORTED</p><h2>Email metadata</h2>'
        if headers:
            body += '<dl class="metadata">'
            for key in ('Subject', 'From', 'To', 'Reply-To', 'Date', 'Message-ID'):
                values = [h.get('decoded_value') or '(undecodable; inspect original header evidence)' for h in headers if h.get('name', '').casefold() == key.casefold()]
                body += '<div><dt>' + key + '</dt><dd>' + escape(' · '.join(values) if values else 'Not observed') + '</dd></div>'
            body += '</dl><p>Header values are message claims. They do not verify the sender or the message date.</p><details><summary>Inspect recorded headers</summary><p>Imported authentication results are untrusted message claims.</p><dl class="metadata">'
            for h in headers:
                body += '<div><dt>' + escape(h.get('name', 'Unnamed')) + '</dt><dd>' + escape(h.get('decoded_value') or 'Undecodable') + '</dd></div>'
            body += '</dl></details>'
        else: body += '<p>Header observations are unavailable under current retention or inspection coverage. Review the preserved snapshot and coverage.</p>'
        body += '</section><section class="card" id="intelligence"><p class="eyebrow">INSPECTION AREAS</p><h2>Signal intelligence</h2><p>Observed signals are grouped by the analyzer that reported them. Related observations are not added into a score.</p><div class="intel-grid">'
        groups = [('static_identity', 'Sender and headers', 'Display-address, reply-domain and bidirectional-text signals; no sender-authentication validation.'), ('static_url', 'URLs and destinations', 'Static syntax and visible-target comparisons; destinations are never visited.'), ('static_qr', 'QR analysis', 'Bounded PNG/JPEG decoding; decoded payloads remain inert.'), ('static_attachment', 'Attachments', 'Selected signatures, names and bounded archive/PDF byte observations; no execution or archive-member extraction.')]
        for analyzer, title, note in groups:
            findings = [f for f in report['findings'] if f['analyzer']['id'] == analyzer]
            coverage = [c for c in report['coverage'] if c['analyzer']['id'] == analyzer]
            body += '<article><h3>' + title + '</h3><p>' + str(len(findings)) + ' reported findings · ' + str(len(coverage)) + ' coverage records</p><p>' + note + '</p>'
            body += ''.join('<a class="signal-link" href="#finding-' + escape(f['id']) + '">' + escape(f['statement']) + '</a>' for f in findings)
            representations = {'static_url': {'extracted_url','normalized_domain'}, 'static_qr': {'qr_payload'}, 'static_identity': set(), 'static_attachment': set()}[analyzer]
            observed = [n for n in report['graph']['evidence'] if n['representation'] in representations]
            if observed:
                body += '<details><summary>Observed representations · ' + str(len(observed)) + '</summary><p>Inert text only. Values are analyzer-reported; never navigate to an untrusted destination.</p>'
                for node in observed[:16]:
                    body += '<p><a href="/runs/' + escape(run_id) + '/evidence/' + escape(node['id']) + '">Inspect ' + escape(human(node['representation'])) + ' evidence</a></p>'
                    try:
                        raw = self.store.read_object(self.store.live_object(node['object_id']))
                        text = raw.decode('utf-8', 'strict')
                        body += '<pre>' + escape(text[:2048]) + '</pre>'
                        if len(text) > 2048: body += '<p>Summary limited to 2,048 characters. Inspect evidence for its full recorded identity and bounded preview.</p>'
                    except UnicodeError: body += '<p>This representation is not valid UTF-8. Inspect the evidence byte identity.</p>'
                    except (ContractError, OSError): body += '<p>Bytes unavailable under current retention or integrity state.</p>'
                if len(observed) > 16: body += '<p>Showing the first 16 representations. Explore the complete evidence list below.</p>'
                body += '</details>'
            if analyzer == 'static_attachment':
                attachments = [(n, d) for n, d in descriptors if d.get('body_kind') == 'attachment']
                body += '<details><summary>Declared attachment inventory · ' + str(len(attachments)) + '</summary>'
                for node, descriptor in attachments:
                    declared = descriptor.get('declared', {})
                    body += '<p><strong>' + escape(declared.get('filename') or 'Unnamed attachment') + '</strong><br>' + escape(descriptor.get('effective_content_type', 'Unknown type')) + ' · <a href="/runs/' + escape(run_id) + '/evidence/' + escape(node['id']) + '">Inspect MIME evidence</a></p>'
                body += '<p>Declared names and types are untrusted observations. Coverage determines which bytes were inspected.</p></details>'
            body += '<p>' + ('Review coverage before interpreting absence of findings.' if coverage else 'This analyzer was not included in this historical snapshot.') + '</p></article>'
        body += '</div><p>Social-engineering context is limited to implemented identity and visible-link comparisons. Intent, urgency and persuasion are not independently classified.</p></section>'
        return body

    def render(self, request, path):
        csrf = request.state.session["csrf"]
        if path == "/":
            rows = investigation_rows(self.store)
            states, concerns = Counter(r['status'] for r in rows), Counter(r['concern'] for r in rows)
            active = sum(n for state, n in states.items() if state not in {'completed','partial','failed','cancelled','interrupted'})
            stats = [('Investigations', len(rows), 'Retained in this workspace'), ('In progress', active, 'Actual application lifecycle'),
                     ('Elevated or high concern', concerns['elevated'] + concerns['high'], 'Current run assessments'), ('Incomplete outcomes', sum(states[s] for s in ('partial','failed','cancelled','interrupted')), 'Review coverage and limitations')]
            body = '<p class="lead">Follow the evidence. Understand the limits. Make a considered decision.</p><div class="stats">' + ''.join('<section class="stat"><p>' + label + '</p><strong>' + str(n) + '</strong><small>' + note + '</small></section>' for label, n, note in stats) + '</div>'
            body += '<div class="two-col"><section class="card"><p class="eyebrow">ASSESSMENT DISTRIBUTION</p><h2>Concern within inspected scope</h2><p>Counts reflect current runs, not detection accuracy.</p><dl class="distribution">' + ''.join('<div><dt>' + badge(c) + '</dt><dd>' + str(concerns[c]) + '</dd></div>' for c in ['high','elevated','low','none_detected','undetermined']) + '</dl></section>'
            body += '<section class="card dark-card"><p class="eyebrow">RUNTIME</p><h2>' + ('Ready to investigate' if self.manager.healthy else 'Attention required') + '</h2><p>Bounded static analysis. Isolated workers. Local evidence.</p><ul><li>Sender and header observations</li><li>URLs, selected attachments and QR images</li><li>No navigation or external enrichment</li></ul><a href="/diagnostics">View runtime diagnostics →</a></section></div>'
            body += '<section class="card"><div class="section-heading"><h2>Investigations</h2><a href="/history">Saved reports →</a></div>' + listings(self.store, query=request.query_params, recent=not bool(request.query_params)) + '</section><p><a href="/?view=all">Browse and filter all investigations</a></p>'
            return document('Overview', body, csrf, active='overview')
        if path == "/history": return document("Saved reports", '<p class="lead">Return to saved evidence and immutable report snapshots.</p><section class="card">' + listings(self.store, saved_only=True, query=request.query_params) + '</section>', csrf, active='history')
        if path == "/new":
            settings = self.store.settings()
            enabled = settings["preserved_evidence_retention_days"] is not None
            checkbox = (' checked' if settings["default_preserve_evidence"] else '') + ('' if enabled else ' disabled')
            return document("New email investigation", '<p class="lead">Inspect a local email without opening its links or executing its content.</p><div class="investigation-grid"><section class="card"><form id="upload-form"><p class="eyebrow">01 / SELECT SOURCE</p><h2>Bring the original email</h2><div id="drop-zone" class="drop-zone"><span class="file-symbol" aria-hidden="true">↓</span><label>Email file (.eml)<input id="email-file" name="email" type="file" accept=".eml,message/rfc822" required aria-describedby="file-help file-selection"></label><p id="file-help">Choose a file or drop it here · One .eml · Maximum 4 MiB</p><p id="file-selection" role="status">No file selected</p></div>'
                + '<p class="eyebrow">02 / SOURCE POLICY</p><h2>Choose what stays</h2><p>Original bytes are hashed. Temporary source is removed after report commit. Saving a report does not preserve its original email.</p>'
                + '<label class="check"><input id="preserve" type="checkbox"' + checkbox + '>Preserve source and derived evidence under the configured policy</label>'
                + '<p>' + ('Preservation duration: ' + escape(settings["preserved_evidence_retention_days"]) + ' days.' if enabled else 'Preservation is disabled until a duration is configured in Settings.')
                + '</p><button type="submit">Start investigation</button></form><progress id="upload-progress" aria-label="Uploading email" hidden></progress></section><aside class="card"><p class="eyebrow">WHAT TO EXPECT</p><h2>Evidence, with context</h2><ol class="steps"><li><strong>Verify input</strong><p>Record byte identity and parse bounded MIME structure.</p></li><li><strong>Inspect signals</strong><p>Inspect declared text, sender headers, selected attachment bytes and PNG/JPEG QR images.</p></li><li><strong>Review assessment</strong><p>Concern and completeness are reported separately, with evidence links and limitations.</p></li></ol><p>No URL visits, remote resources, attachment execution or sender-authentication verification.</p></aside></div>', csrf, active='new')
        if path == "/settings":
            value = self.store.settings()
            body = '<section class="card"><form id="settings-form" data-revision="' + str(value["revision"]) + '"><label>Saved report retention (days)<input name="saved" type="number" min="1" max="3650" value="' + str(value["saved_report_retention_days"]) + '" required></label>'
            body += '<label>Preserved evidence retention (days; blank disables preservation)<input name="preserved" type="number" min="1" max="3650" value="' + escape(value["preserved_evidence_retention_days"] or '') + '"></label>'
            body += '<button type="submit">Save settings</button></form><p>Request preservation separately for each investigation. Temporary source remains the default. External enrichment is disabled.</p></section>'
            body = '<p class="lead">Control retention and understand the boundaries of this local workspace.</p><div class="two-col">' + body + '<section class="card"><h2>Privacy and browser session</h2><p>Analysis stays local. External enrichment is disabled. Email HTML, suspicious links and binary attachments remain inert.</p><p>Browser sessions expire after 8 hours, or 1 hour of inactivity. An application restart revokes browser sessions.</p><button class="secondary" data-action="logout">Disconnect this browser</button><h3>Supported input</h3><p>.eml up to 4 MiB · MIME depth 12 · Up to 128 parts · Bounded analysis deadline of 15 seconds.</p><p>Static inspections cover URLs, sender headers, selected attachment signatures and PNG/JPEG QR images. No dynamic malware analysis or real-world accuracy claim.</p><a href="/diagnostics">Analyzer and runtime diagnostics →</a></section></div>'
            return document("Settings", body, csrf, active='settings')
        if path == "/diagnostics":
            with self.store.lock:
                rows = self.store.db.execute("SELECT id,code,created_at FROM diagnostics ORDER BY created_at DESC LIMIT 50").fetchall()
            body = '<section class="card"><p>Worker dispatch: ' + ('available' if self.manager.healthy else 'unavailable; restart after reviewing diagnostics') + '</p><p>Disk I/O throttling: unavailable on the qualified rootless environment.</p><p>Profile release qualification: pending.</p><pre>'
            body += escape('\n'.join(' · '.join(row) for row in rows) or 'No diagnostic events recorded.') + '</pre></section>'
            body += '<section class="card"><h2>Analyzer availability</h2><p>Selected profile: <code>' + escape(self.manager.manifest['profile_id']) + '</code></p><ul>' + ''.join('<li>' + escape(a['id']) + ' · ' + escape(a['version']) + '</li>' for a in self.manager.manifest['analyzers']) + '</ul><p>Availability describes the selected implementation, not independent release qualification. Archive members, PDF semantics, unsupported formats and sender authentication remain outside the inspected scope.</p></section>'
            return document("Diagnostics", body, csrf, active='diagnostics')
        fields = path.strip('/').split('/')
        require(len(fields) >= 2 and fields[0] == "runs", "NOT_FOUND")
        run_id = fields[1]
        validate("RunId", run_id)
        run = self.store.run(run_id)
        if len(fields) == 2:
            return document("Investigation status", '<p class="lead">Your investigation is progressing through the application lifecycle.</p><section class="card" id="run-status" data-run="' + escape(run_id) + '"><p class="eyebrow">LIVE STATUS / NO SIMULATED PERCENTAGES</p><h2 id="state" aria-live="polite">' + escape(run["state"]) + '</h2><p id="state-description">Waiting for the latest application state.</p><ol class="lifecycle"><li>Receive input</li><li>Queue isolated worker</li><li>Inspect evidence</li><li>Commit report</li></ol><details><summary>Run identity</summary><p class="mono">' + escape(run_id) + '</p></details><p>Keep this page open or return from Overview. Only the application commits the final result.</p><button class="secondary" data-action="cancel" data-run="' + escape(run_id) + '">Cancel investigation</button><p><a href="/runs/' + escape(run_id) + '/report">Open report</a></p></section>', csrf)
        report = self.store.report(run_id)
        if len(fields) == 4 and fields[2] == "evidence":
            validate("EvidenceId", fields[3])
            node = next((n for n in report["graph"]["evidence"] if n["id"] == fields[3]), None)
            require(node is not None, "EVIDENCE_MISSING")
            metadata = json.dumps(node, indent=2, ensure_ascii=False)
            obj = next((o for o in report['graph']['objects'] if o['id'] == node['object_id']), {})
            body = '<nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/">Overview</a><span>/</span><a href="/runs/' + escape(run_id) + '/report">Investigation report</a><span>/ Evidence</span></nav><section class="card"><p class="eyebrow">' + escape(human(node['representation'])) + '</p><h2>Evidence metadata</h2><dl class="metadata">' + ''.join('<div><dt>' + label + '</dt><dd class="mono">' + escape(value) + '</dd></div>' for label, value in [('Evidence ID', node['id']), ('Representation', node['representation']), ('Trust', node['trust']), ('SHA-256', obj.get('sha256', 'Unavailable')), ('Byte length', obj.get('byte_length', 'Unavailable'))]) + '</dl><details><summary>Full provenance record</summary><pre>' + escape(metadata) + '</pre></details></section>'
            if node["representation"] != "raw_eml":
                try:
                    obj = self.store.live_object(node["object_id"])
                    raw = self.store.read_object(obj)
                    body += evidence_preview(node["representation"], raw)
                except (ContractError, OSError):
                    body += '<p class="notice">Evidence bytes are unavailable under the current retention or integrity state. Historical snapshot metadata is preserved.</p>'
            body += '<p><a href="/runs/' + escape(run_id) + '/report">Back to report</a></p>'
            body += '<ul>' + ''.join('<li><a href="/runs/' + escape(run_id) + '/evidence/' + escape(parent) + '">Parent evidence: ' + escape(parent) + '</a></li>' for parent in node["parent_ids"]) + '</ul>'
            children = [n for n in report['graph']['evidence'] if node['id'] in n['parent_ids']]
            body += '<section class="card"><h2>Related representations</h2><ul>' + (''.join('<li><a href="/runs/' + escape(run_id) + '/evidence/' + escape(n['id']) + '">' + escape(human(n['representation'])) + ' · ' + escape(n['id']) + '</a></li>' for n in children) or '<li>No derived child representations recorded.</li>') + '</ul></section>'
            return document("Evidence inspection", body, csrf)
        require(len(fields) == 3 and fields[2] in {"report", "mime"}, "NOT_FOUND")
        assessment = report["assessment"]
        body = '<nav class="breadcrumbs" aria-label="Breadcrumb"><a href="/">Overview</a><span>/ Investigation ' + escape(run_id[-8:]) + '</span></nav><nav class="report-nav" aria-label="Report sections">' + ''.join('<a href="#' + key + '">' + label + '</a>' for key, label in [('assessment','Assessment'),('message','Message'),('findings','Findings'),('intelligence','Intelligence'),('coverage','Coverage'),('evidence','Evidence')]) + '</nav>'
        body += '<section class="card assessment ' + ('attention' if assessment['concern'] in {'high','elevated'} else '') + '" id="assessment"><p class="eyebrow">STATIC ASSESSMENT</p><div class="assessment-grid"><div><h2>Concern: ' + escape(assessment["concern"]) + '</h2><p>' + escape(assessment["rationale"]) + '</p></div><div class="coverage-summary"><span>INSPECTION COMPLETENESS</span><strong>' + escape(human(assessment['completeness'])) + '</strong>' + badge(report['run_state']) + '</div></div><p>Recorded ' + timestamp(report['created_at']) + ' · ' + str(len(report['findings'])) + ' findings · ' + str(len(report['graph']['evidence'])) + ' evidence nodes</p><div class="actions">'
        body += '<button data-action="save" data-run="' + escape(run_id) + '">Save report</button> <a class="button secondary" href="/runs/' + escape(run_id) + '/export">Export JSON snapshot</a> <button class="secondary" data-action="delete" data-investigation="' + escape(run["investigation_id"]) + '">Delete investigation</button></div>'
        inv = self.store.investigation(run['investigation_id'])
        with self.store.lock:
            retention = self.store.db.execute('SELECT saved_at,expires_at FROM investigations WHERE id=?', (inv['id'],)).fetchone()
        body += '<p class="retention">' + ('Saved report' if retention['saved_at'] else 'Unsaved report') + ' · Investigation expires ' + timestamp(retention['expires_at']) + '. Saving a report does not preserve source bytes.</p>'
        if len(inv['run_ids']) > 1:
            body += '<details><summary>Run history · ' + str(len(inv['run_ids'])) + ' immutable snapshots</summary><ul>' + ''.join('<li><a href="/runs/' + escape(r) + '/report">' + escape(r) + '</a></li>' for r in inv['run_ids']) + '</ul></details>'
        body += '</section>'
        original = report["graph"]["objects"][0]
        try:
            self.store.live_object(original["id"])
            availability = "Original source is currently retained under the configured policy."
        except ContractError:
            availability = "Original source bytes are unavailable. Temporary source is removed after the report commits."
        if inv['preserve_evidence'] and availability.startswith('Original source is'):
            availability += ' Reanalysis creates a new run and preserves this snapshot.'
            body += '<button class="secondary" data-action="reanalyze" data-investigation="' + escape(inv['id']) + '">Reanalyze preserved source</button>'
        identity = '<section class="card"><h2>Observed input identity</h2><p>SHA-256 is byte identity, not sender authenticity.</p><p>' + availability + '</p><p>Input bytes: ' + str(original["byte_length"]) + '</p><p class="mono">SHA-256: ' + escape(original["sha256"]) + '</p><details><summary>Historical object metadata at snapshot creation</summary><pre>' + escape(json.dumps(original, indent=2)) + '</pre></details></section>'
        priority = {'high':0,'elevated':1,'low':2,'informational':3}
        body += '<section class="card" id="findings"><p class="eyebrow">PRIORITIZED OBSERVATIONS</p><h2>Findings</h2>' + (''.join('<article class="finding" id="finding-' + escape(f['id']) + '">' + badge(f['concern']) + '<h3>' + escape(f["statement"]) + '</h3><p>' + escape(f["explanation"]) + '</p><p class="muted">' + escape(' '.join(f["limitations"])) + '</p><details><summary>Rule and analyzer provenance</summary><p><code>' + escape(f['rule_id']) + '</code> · ' + escape(f['analyzer']['id']) + ' · ' + escape(f['analyzer']['version']) + '</p></details><ul class="evidence-links">' + ''.join('<li><a href="/runs/' + escape(run_id) + '/evidence/' + escape(evidence) + '">Inspect supporting evidence: ' + escape(evidence) + '</a></li>' for evidence in f["evidence_ids"]) + '</ul></article>' for f in sorted(report["findings"], key=lambda f: priority.get(f['concern'],4))) or '<p>No rule findings were produced within the selected scope. This does not establish safety.</p>') + '</section>'
        body += self.metadata(report, run_id) + identity
        body += '<section class="card" id="coverage"><p class="eyebrow">BOUNDARIES OF THIS ASSESSMENT</p><h2>Coverage and limitations</h2><div class="table-wrap"><table><thead><tr><th>Analyzer</th><th>Outcome</th><th>Reason</th><th>Target evidence</th></tr></thead><tbody>' + ''.join('<tr><td>' + escape(c['analyzer']['id']) + '</td><td>' + badge(c['outcome']) + '</td><td>' + escape(human(c['reason_code'])) + '</td><td><a href="/runs/' + escape(run_id) + '/evidence/' + escape(c['target_id']) + '">' + escape(c['target_id']) + '</a></td></tr>' for c in report['coverage']) + '</tbody></table></div><details><summary>Full coverage records and enforced limits</summary><pre>' + escape(json.dumps(report["coverage"], indent=2)) + '</pre></details><h3>Uncertainty</h3><ul>' + ''.join('<li>' + escape(x) + '</li>' for x in assessment["uncertainties"]) + '</ul><h3>Recommended next steps</h3><ol><li>Inspect each concern-bearing finding and its cited evidence.</li><li>Verify unexpected requests with the sender through a separately trusted channel.</li><li>Review incomplete inspection areas before deciding how to handle the message. Do not open suspicious destinations or execute attachments.</li></ol></section>'
        body += '<section class="card" id="evidence"><h2>MIME structure and evidence</h2><p>Parsed structure remains analyzer-reported. Indentation follows validated parent relationships. All representations remain inert.</p><ul class="evidence">'
        depths = {}
        for node in report["graph"]["evidence"]:
            depth = min(20, max((depths.get(parent, 0) + 1 for parent in node["parent_ids"]), default=0))
            depths[node["id"]] = depth
            body += '<li class="depth-' + str(depth) + '"><a href="/runs/' + escape(run_id) + '/evidence/' + escape(node["id"]) + '">' + escape(node["representation"]) + ' · ' + escape(node["id"]) + '</a><small>' + escape(node["trust"]) + ' · Parent: ' + escape(', '.join(node["parent_ids"]) or 'original input') + '</small></li>'
        body += '</ul></section><section class="card"><h2>Frozen versions and provenance</h2><p class="mono">Snapshot: ' + escape(report["snapshot_sha256"]) + '</p><details><summary>Inspect immutable analysis manifest</summary><pre>' + escape(json.dumps(report["manifest"], indent=2)) + '</pre></details></section>'
        return document("Investigation report", body, csrf)
