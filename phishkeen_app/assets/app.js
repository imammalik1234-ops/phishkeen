'use strict';
const feedback = document.getElementById('feedback');
const csrf = document.querySelector('meta[name="csrf"]').content;
function say(message, error = false) { feedback.textContent = message; feedback.classList.toggle('error', error); if (error) feedback.focus(); }
async function api(path, method = 'GET', body, raw = false) {
  const headers = {};
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
  if (body !== undefined) headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  let response;
  try { response = await fetch(path, {method, headers, credentials: 'same-origin', body: body === undefined ? undefined : raw ? body : JSON.stringify(body)}); }
  catch (_) { throw new Error('Cannot reach the local application. Check that PhishKeen is running, then reload this page.'); }
  const value = await response.json();
  if (!response.ok) throw new Error(`${value.error.message} · Diagnostic ${value.error.diagnostic_id}${response.status === 401 ? ' Your session may have expired. Open /pair to connect this browser again.' : ''}`);
  return value.data ?? value;
}
const pairing = document.getElementById('pair-form');
if (pairing) pairing.addEventListener('submit', async event => {
  event.preventDefault();
  const button = pairing.querySelector('button');
  if (button.disabled) return;
  button.disabled = true;
  try { await api('/pair', 'POST', {code: pairing.elements.code.value, csrf}); location.assign('/'); }
  catch (error) { say(error.message, true); button.disabled = false; }
});
// Navigation preferences contain no session or investigation data.
const toggles = document.querySelectorAll('.nav-toggle');
const mobile = matchMedia('(max-width: 760px)');
function navigation() {
  const expanded = mobile.matches ? document.body.classList.contains('nav-open') : !document.body.classList.contains('collapsed');
  toggles.forEach(button => { button.setAttribute('aria-expanded', String(expanded)); const span = button.querySelector('span'); if (!button.classList.contains('mobile-menu')) span.textContent = expanded ? 'Collapse sidebar' : 'Expand sidebar'; button.setAttribute('aria-label', span.textContent); });
  const sidebar = document.getElementById('sidebar');
  if (sidebar) sidebar.inert = mobile.matches && !expanded;
}
try { if (localStorage.getItem('pk-sidebar') === 'collapsed') document.body.classList.add('collapsed'); } catch (_) {}
toggles.forEach(button => button.addEventListener('click', () => {
  if (mobile.matches) { document.body.classList.remove('collapsed'); document.body.classList.toggle('nav-open'); }
  else { document.body.classList.toggle('collapsed'); try { localStorage.setItem('pk-sidebar', document.body.classList.contains('collapsed') ? 'collapsed' : 'expanded'); } catch (_) {} }
  navigation();
}));
document.addEventListener('keydown', event => { if (event.key === 'Escape' && document.body.classList.contains('nav-open')) { document.body.classList.remove('nav-open'); navigation(); document.querySelector('.mobile-menu').focus(); } });
mobile.addEventListener('change', navigation);
navigation();
function confirmation(title, message, label) {
  return new Promise(resolve => {
    const previous = document.activeElement;
    const dialog = document.createElement('dialog'); dialog.className = 'card';
    const heading = document.createElement('h2'); heading.id = 'confirmation-title'; heading.textContent = title;
    const text = document.createElement('p'); text.textContent = message;
    const cancel = document.createElement('button'); cancel.className = 'secondary'; cancel.textContent = 'Keep investigation';
    const accept = document.createElement('button'); accept.textContent = label; accept.className = 'danger';
    let accepted = false;
    cancel.addEventListener('click', () => dialog.close());
    accept.addEventListener('click', () => { accepted = true; dialog.close(); });
    dialog.addEventListener('keydown', event => {
      if (event.key !== 'Tab') return;
      if (event.shiftKey && document.activeElement === cancel) { event.preventDefault(); accept.focus(); }
      else if (!event.shiftKey && document.activeElement === accept) { event.preventDefault(); cancel.focus(); }
    });
    dialog.setAttribute('aria-labelledby', heading.id); dialog.append(heading, text, cancel, accept);
    dialog.addEventListener('close', () => { dialog.remove(); previous.focus(); resolve(accepted); }, {once: true});
    document.body.append(dialog); dialog.showModal(); cancel.focus();
  });
}
const upload = document.getElementById('upload-form');
const fileInput = document.getElementById('email-file');
function validateFile(file) {
  return file && /\.eml$/i.test(file.name) && file.size > 0 && file.size <= 4194304;
}
if (fileInput) {
  fileInput.addEventListener('change', () => {
    const file = fileInput.files[0];
    document.getElementById('file-selection').textContent = file ? `${file.name} · ${file.size.toLocaleString()} bytes` : 'No file selected';
    if (file && !validateFile(file)) say('Choose a nonempty .eml file up to 4 MiB.', true);
    else say('');
  });
  const zone = document.getElementById('drop-zone');
  for (const name of ['dragenter', 'dragover']) zone.addEventListener(name, event => { event.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', event => {
    event.preventDefault(); zone.classList.remove('dragover');
    if (event.dataTransfer.files.length !== 1 || !validateFile(event.dataTransfer.files[0])) return say('Drop one nonempty .eml file up to 4 MiB.', true);
    fileInput.files = event.dataTransfer.files; fileInput.dispatchEvent(new Event('change'));
  });
}
if (upload) upload.addEventListener('submit', async event => {
  event.preventDefault();
  const file = document.getElementById('email-file').files[0];
  if (!validateFile(file)) return say('Choose a nonempty .eml file up to 4 MiB.', true);
  const button = upload.querySelector('button'); button.disabled = true;
  const progress = document.getElementById('upload-progress'); progress.hidden = false;
  try {
    const inv = await api('/api/v1/investigations', 'POST', {schema_version: '1.0.0', input_kind: 'eml', preserve_evidence: document.getElementById('preserve').checked, profile_id: 'static-threat-v1'});
    say('Uploading original bytes…');
    const run = await api(`/api/v1/investigations/${inv.id}/input`, 'PUT', file, true);
    location.assign(`/runs/${run.id}`);
  } catch (error) { say(error.message, true); button.disabled = false; progress.hidden = true; }
});
for (const button of document.querySelectorAll('[data-action]')) button.addEventListener('click', async () => {
  button.disabled = true;
  try {
    const action = button.dataset.action;
    if (action === 'logout') { await api('/logout', 'POST', {}); location.assign('/pair'); }
    if (action === 'reanalyze') { const run = await api(`/api/v1/investigations/${button.dataset.investigation}/reanalyze`, 'POST', {schema_version: '1.0.0', profile_id: 'static-threat-v1'}); location.assign(`/runs/${run.id}`); }
    if (action === 'cancel') { await api(`/api/v1/runs/${button.dataset.run}/cancel`, 'POST', {}); say('Cancellation requested. Waiting for cleanup.'); }
    if (action === 'save') {
      const receipt = await api(`/api/v1/runs/${button.dataset.run}/save`, 'POST', {schema_version: '1.0.0', save_report: true});
      say(`Saved until ${receipt.expires_at}`);
      const retention = document.querySelector('.retention');
      if (retention) retention.textContent = `Saved report · Investigation expires ${new Date(receipt.expires_at).toLocaleString(undefined, {timeZone: 'UTC'})} UTC. Saving a report does not preserve source bytes.`;
    }
    if (action === 'delete') {
      // Keep the trigger focusable while the modal restores keyboard focus.
      button.disabled = false;
      if (!await confirmation('Delete investigation?', 'This hides the investigation and schedules deletion of retained evidence. This action cannot be undone. Existing retention policies do not prevent requested deletion.', 'Delete investigation')) return;
      button.disabled = true;
      await api(`/api/v1/investigations/${button.dataset.investigation}`, 'DELETE'); location.assign('/');
    }
  } catch (error) { say(error.message, true); button.disabled = false; }
});
const settings = document.getElementById('settings-form');
if (settings) settings.addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const value = await api('/api/v1/settings', 'PATCH', {schema_version: '1.0.0', expected_revision: Number(settings.dataset.revision), saved_report_retention_days: Number(settings.elements.saved.value), preserved_evidence_retention_days: settings.elements.preserved.value === '' ? null : Number(settings.elements.preserved.value)});
    settings.dataset.revision = value.revision; say('Settings saved.');
  } catch (error) { say(error.message, true); }
});
const status = document.getElementById('run-status');
if (status) {
  async function poll() {
    try {
      const run = await api(`/api/v1/runs/${status.dataset.run}`);
      document.getElementById('state').textContent = run.state;
      const stages = {awaiting_input: 0, receiving: 0, queued: 1, running: 2, finalizing: 3};
      const descriptions = {awaiting_input: 'Waiting for source bytes.', receiving: 'Receiving the original email.', queued: 'Waiting for an isolated worker.', running: 'Inspecting bounded evidence. Destinations remain unopened.', finalizing: 'Validating and committing the report.', cancelling: 'Cancellation requested. Waiting for worker cleanup.', completed: 'Inspection completed.', partial: 'Report available with incomplete inspection areas.', failed: 'Inspection failed. Review coverage and Diagnostics before retrying.', cancelled: 'Investigation cancelled. Cleanup is application-managed.', interrupted: 'Investigation interrupted by an application restart. Start a new investigation or reanalyze retained source.'};
      document.getElementById('state-description').textContent = descriptions[run.state] || 'Waiting for the next application state.';
      status.querySelectorAll('.lifecycle li').forEach((item, index) => { const current = stages[run.state] === index; item.classList.toggle('current', current); if (current) item.setAttribute('aria-current', 'step'); else item.removeAttribute('aria-current'); });
      if (['completed','partial','failed','cancelled','interrupted'].includes(run.state)) {
        status.querySelector('button').disabled = true;
        if (run.assessment_id) location.replace(`/runs/${run.id}/report`);
        else say(`Investigation ${run.state}. No committed report is available; see Diagnostics.`);
      } else setTimeout(poll, 500);
    } catch (error) { say(error.message + ' Reload this page to reconnect to progress updates.', true); }
  }
  poll();
}
