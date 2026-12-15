'use strict';
const feedback = document.getElementById('feedback');
const csrf = document.querySelector('meta[name="csrf"]').content;
function say(message) { feedback.textContent = message; }
async function api(path, method = 'GET', body, raw = false) {
  const headers = {};
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
  if (body !== undefined) headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  const response = await fetch(path, {method, headers, credentials: 'same-origin', body: body === undefined ? undefined : raw ? body : JSON.stringify(body)});
  const value = await response.json();
  if (!response.ok) throw new Error(`${value.error.message} · Diagnostic ${value.error.diagnostic_id}`);
  return value.data ?? value;
}
const pairing = document.getElementById('pair-form');
if (pairing) pairing.addEventListener('submit', async event => {
  event.preventDefault();
  const button = pairing.querySelector('button');
  if (button.disabled) return;
  button.disabled = true;
  try { await api('/pair', 'POST', {code: pairing.elements.code.value, csrf}); location.assign('/'); }
  catch (error) { say(error.message); button.disabled = false; }
});
const upload = document.getElementById('upload-form');
if (upload) upload.addEventListener('submit', async event => {
  event.preventDefault();
  const file = document.getElementById('email-file').files[0];
  if (!file || file.size === 0 || file.size > 4194304) return say('Choose a nonempty .eml file up to 4 MiB.');
  const button = upload.querySelector('button'); button.disabled = true;
  const progress = document.getElementById('upload-progress'); progress.hidden = false;
  try {
    const inv = await api('/api/v1/investigations', 'POST', {schema_version: '1.0.0', input_kind: 'eml', preserve_evidence: document.getElementById('preserve').checked, profile_id: 'static-threat-v1'});
    say('Uploading original bytes…');
    const run = await api(`/api/v1/investigations/${inv.id}/input`, 'PUT', file, true);
    location.assign(`/runs/${run.id}`);
  } catch (error) { say(error.message); button.disabled = false; progress.hidden = true; }
});
for (const button of document.querySelectorAll('[data-action]')) button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    const action = button.dataset.action;
    if (action === 'cancel') { await api(`/api/v1/runs/${button.dataset.run}/cancel`, 'POST', {}); say('Cancellation requested. Waiting for cleanup.'); }
    if (action === 'save') { const receipt = await api(`/api/v1/runs/${button.dataset.run}/save`, 'POST', {schema_version: '1.0.0', save_report: true}); say(`Saved until ${receipt.expires_at}`); }
    if (action === 'delete') {
      if (!confirm('Delete this investigation and its retained evidence?')) { button.disabled = false; return; }
      await api(`/api/v1/investigations/${button.dataset.investigation}`, 'DELETE'); location.assign('/');
    }
  } catch (error) { say(error.message); button.disabled = false; }
});
const settings = document.getElementById('settings-form');
if (settings) settings.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const value = await api('/api/v1/settings', 'PATCH', {schema_version: '1.0.0', expected_revision: Number(settings.dataset.revision), saved_report_retention_days: Number(settings.elements.saved.value), preserved_evidence_retention_days: settings.elements.preserved.value === '' ? null : Number(settings.elements.preserved.value)});
    settings.dataset.revision = value.revision; say('Settings saved.');
  } catch (error) { say(error.message); }
});
const status = document.getElementById('run-status');
if (status) {
  async function poll() {
    try {
      const run = await api(`/api/v1/runs/${status.dataset.run}`);
      document.getElementById('state').textContent = run.state;
      if (['completed','partial','failed','cancelled','interrupted'].includes(run.state)) {
        status.querySelector('button').disabled = true;
        if (run.assessment_id) location.replace(`/runs/${run.id}/report`);
        else say(`Investigation ${run.state}. No committed report is available; see Diagnostics.`);
      } else setTimeout(poll, 500);
    } catch (error) { say(error.message); }
  }
  poll();
}
