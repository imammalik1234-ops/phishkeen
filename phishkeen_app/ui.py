"""Escaped server-rendered product pages. Email HTML is always inert text."""
import html
import json

from phishkeen_contracts.validation import ContractError, identifier, load_json, require, validate


def escape(value):
    return html.escape(str(value), quote=True)


def document(title, body, csrf=""):
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' \
        + '<meta name="csrf" content="' + escape(csrf) + '"><title>' + escape(title) + ' · PhishKeen</title>' \
        + '<link rel="stylesheet" href="/assets/app.css"><script src="/assets/app.js" defer></script></head><body>' \
        + '<header><a class="brand" href="/">PhishKeen</a><nav aria-label="Main"><a href="/new">New investigation</a><a href="/history">Saved reports</a><a href="/settings">Settings</a><a href="/diagnostics">Diagnostics</a></nav></header>' \
        + '<main><p class="eyebrow">LOCAL EMAIL INSPECTION · MIME INVENTORY</p><h1>' + escape(title) + '</h1>' \
        + '<p class="notice">MIME inventory does not determine whether an email is safe. URLs, attachments, QR content and impersonation are not inspected.</p>' \
        + '<p id="feedback" role="status" aria-live="polite"></p>' + body + '</main><footer>Private local workspace · No external enrichment · Development release</footer></body></html>'


def listings(store, *, saved_only=False):
    items = store.history(saved_only=saved_only)
    if not items: return '<section class="card"><h2>No investigations yet</h2><p>Start with a local .eml file.</p><a class="button" href="/new">New investigation</a></section>'
    rows = []
    for item in items[:100]:
        rows.append('<tr><td><a href="/runs/' + escape(item["current_run_id"]) + '">' + escape(item["id"]) + '</a></td><td>'
                    + escape(item["created_at"]) + '</td><td><span class="badge">' + escape(item["status"]) + '</span></td><td>'
                    + ('Preserved by request' if item["preserve_evidence"] else 'Temporary source') + '</td></tr>')
    return '<div class="table-wrap"><table><caption>Recent investigations</caption><thead><tr><th>Investigation</th><th>Created</th><th>Status</th><th>Evidence policy</th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>'


class UI:
    def __init__(self, manager):
        self.manager, self.store = manager, manager.store

    def render(self, request, path):
        csrf = request.state.session["csrf"]
        if path == "/": return document("Investigations", listings(self.store), csrf)
        if path == "/history": return document("Saved reports", listings(self.store, saved_only=True), csrf)
        if path == "/new":
            settings = self.store.settings()
            enabled = settings["preserved_evidence_retention_days"] is not None
            checkbox = (' checked' if settings["default_preserve_evidence"] else '') + ('' if enabled else ' disabled')
            return document("New email investigation", '<section class="card"><form id="upload-form"><label>Email file (.eml)<input id="email-file" name="email" type="file" accept=".eml,message/rfc822" required></label>'
                + '<p>Maximum 4 MiB. Original bytes are hashed and temporary by default. Source content is never rendered as active HTML.</p>'
                + '<label class="check"><input id="preserve" type="checkbox"' + checkbox + '>Preserve source and derived evidence under the configured policy</label>'
                + '<p>' + ('Preservation duration: ' + escape(settings["preserved_evidence_retention_days"]) + ' days.' if enabled else 'Preservation is disabled until a duration is configured in Settings.')
                + '</p><button type="submit">Start investigation</button></form><progress id="upload-progress" hidden></progress></section>', csrf)
        if path == "/settings":
            value = self.store.settings()
            body = '<section class="card"><form id="settings-form" data-revision="' + str(value["revision"]) + '"><label>Saved report retention (days)<input name="saved" type="number" min="1" max="3650" value="' + str(value["saved_report_retention_days"]) + '" required></label>'
            body += '<label>Preserved evidence retention (days; blank disables preservation)<input name="preserved" type="number" min="1" max="3650" value="' + escape(value["preserved_evidence_retention_days"] or '') + '"></label>'
            body += '<button type="submit">Save settings</button></form><p>Request preservation separately for each investigation. Temporary source remains the default. External enrichment is disabled.</p></section>'
            return document("Settings", body, csrf)
        if path == "/diagnostics":
            with self.store.lock:
                rows = self.store.db.execute("SELECT id,code,created_at FROM diagnostics ORDER BY created_at DESC LIMIT 50").fetchall()
            body = '<section class="card"><p>Worker dispatch: ' + ('available' if self.manager.healthy else 'unavailable; restart after reviewing diagnostics') + '</p><p>Disk I/O throttling: unavailable on the qualified rootless environment.</p><p>Profile release qualification: pending.</p><pre>'
            body += escape('\n'.join(' · '.join(row) for row in rows) or 'No diagnostic events recorded.') + '</pre></section>'
            return document("Diagnostics", body, csrf)
        fields = path.strip('/').split('/')
        require(len(fields) >= 2 and fields[0] == "runs", "NOT_FOUND")
        run_id = fields[1]
        validate("RunId", run_id)
        run = self.store.run(run_id)
        if len(fields) == 2:
            return document("Investigation status", '<section class="card" id="run-status" data-run="' + escape(run_id) + '"><h2 id="state">' + escape(run["state"]) + '</h2><p class="mono">' + escape(run_id) + '</p><p>Only the application commits the final result.</p><button data-action="cancel" data-run="' + escape(run_id) + '">Cancel investigation</button><p><a href="/runs/' + escape(run_id) + '/report">Open report</a></p></section>', csrf)
        report = self.store.report(run_id)
        if len(fields) == 4 and fields[2] == "evidence":
            validate("EvidenceId", fields[3])
            node = next((n for n in report["graph"]["evidence"] if n["id"] == fields[3]), None)
            require(node is not None, "EVIDENCE_MISSING")
            metadata = json.dumps(node, indent=2, ensure_ascii=False)
            body = '<section class="card"><h2>Evidence metadata</h2><pre>' + escape(metadata) + '</pre></section>'
            if node["representation"] != "raw_eml":
                try:
                    obj = self.store.live_object(node["object_id"])
                    raw = self.store.read_object(obj)
                    descriptor = load_json(raw, maximum=524288)
                    body += '<section class="card"><h2>Inert descriptor text</h2><pre>' + escape(json.dumps(descriptor, indent=2, ensure_ascii=False)) + '</pre></section>'
                except (ContractError, OSError):
                    body += '<p class="notice">Evidence bytes are unavailable under the current retention or integrity state. Historical snapshot metadata is preserved.</p>'
            return document("Evidence inspection", body, csrf)
        require(len(fields) == 3 and fields[2] in {"report", "mime"}, "NOT_FOUND")
        assessment = report["assessment"]
        body = '<section class="card"><p class="eyebrow">ASSESSMENT</p><h2>Concern: ' + escape(assessment["concern"]) + '</h2><p>' + escape(assessment["rationale"]) + '</p><p>Selected MIME inventory: ' + escape(assessment["completeness"]) + ' · Run: ' + escape(report["run_state"]) + '</p>'
        body += '<button data-action="save" data-run="' + escape(run_id) + '">Save report</button> <a class="button secondary" href="/runs/' + escape(run_id) + '/export">Export JSON snapshot</a> <button class="secondary" data-action="delete" data-investigation="' + escape(run["investigation_id"]) + '">Delete investigation</button></section>'
        original = report["graph"]["objects"][0]
        try:
            self.store.live_object(original["id"])
            availability = "Original source is currently retained under the configured policy."
        except ContractError:
            availability = "Original source bytes are unavailable. Temporary source is removed after the report commits."
        body += '<section class="card"><h2>Observed input identity</h2><p>SHA-256 is byte identity, not sender authenticity.</p><p>' + availability + '</p><p>Input bytes: ' + str(original["byte_length"]) + '</p><p class="mono">SHA-256: ' + escape(original["sha256"]) + '</p><details><summary>Historical object metadata at snapshot creation</summary><pre>' + escape(json.dumps(original, indent=2)) + '</pre></details></section>'
        body += '<section class="card"><h2>Findings</h2>' + (''.join('<article><h3>' + escape(f["statement"]) + '</h3><p>' + escape(f["explanation"]) + '</p><p>' + escape(' '.join(f["limitations"])) + '</p></article>' for f in report["findings"]) or '<p>No structural findings were produced. Safety remains undetermined.</p>') + '</section>'
        body += '<section class="card"><h2>Coverage and limitations</h2><pre>' + escape(json.dumps(report["coverage"], indent=2)) + '</pre><ul>' + ''.join('<li>' + escape(x) + '</li>' for x in assessment["uncertainties"]) + '</ul></section>'
        body += '<section class="card"><h2>MIME structure and evidence</h2><p>Parsed structure remains analyzer-reported. Indentation follows validated parent relationships.</p><ul class="evidence">'
        depths = {}
        for node in report["graph"]["evidence"]:
            depth = min(20, max((depths.get(parent, 0) + 1 for parent in node["parent_ids"]), default=0))
            depths[node["id"]] = depth
            body += '<li class="depth-' + str(depth) + '"><a href="/runs/' + escape(run_id) + '/evidence/' + escape(node["id"]) + '">' + escape(node["representation"]) + ' · ' + escape(node["id"]) + '</a><small>' + escape(node["trust"]) + ' · Parent: ' + escape(', '.join(node["parent_ids"]) or 'original input') + '</small></li>'
        body += '</ul></section><section class="card"><h2>Frozen versions and provenance</h2><pre>' + escape(json.dumps(report["manifest"], indent=2)) + '</pre><p class="mono">Snapshot: ' + escape(report["snapshot_sha256"]) + '</p></section>'
        return document("Investigation report", body, csrf)
