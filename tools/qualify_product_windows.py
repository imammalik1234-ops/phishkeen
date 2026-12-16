"""Native Chrome product acceptance on the existing installation; synthetic data only.

No credential values, form traces, raw emails or exception details are recorded.
Retention settings are restored, and only this tool's own investigation is deleted.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import time

from playwright.sync_api import sync_playwright
from qualify_pairing_windows import ROOT, ORIGIN, installation, pairing_code, require, wsl

STAGE = 'initialization'
CHECKS = []
SCREENSHOTS = []


def contrast(page, selector):
    colors = page.locator(selector).first.evaluate('''element => {
      const foreground = getComputedStyle(element).color;
      let parent = element;
      while (parent && ['rgba(0, 0, 0, 0)', 'transparent'].includes(getComputedStyle(parent).backgroundColor)) parent = parent.parentElement;
      return [foreground, parent ? getComputedStyle(parent).backgroundColor : 'rgb(255, 255, 255)'];
    }''')
    def luminance(value):
        rgb = [float(x)/255 for x in re.findall(r'[\d.]+', value)[:3]]
        linear = [x/12.92 if x <= .04045 else ((x+.055)/1.055)**2.4 for x in rgb]
        return sum(x*w for x, w in zip(linear, [.2126,.7152,.0722]))
    light, dark = sorted([luminance(c) for c in colors], reverse=True)
    return round((light+.05)/(dark+.05), 2)


def checked(condition, name):
    require(condition, name)
    CHECKS.append(name)
    print('Verified: ' + name, flush=True)


def main():
    global STAGE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--analysis-report', type=Path, required=True)
    parser.add_argument('--screenshot-prefix', default='batch4', help='New namespace preserves prior captures')
    args = parser.parse_args()
    require(not args.report.exists(), 'REPORT_EXISTS')
    require(re.fullmatch(r'[a-z0-9-]{1,64}', args.screenshot_prefix), 'INVALID_SCREENSHOT_PREFIX')
    analysis = json.loads(args.analysis_report.read_text())
    raw = base64.b64decode(wsl('.venv/app/bin/python', '-B', '-c', "import sys,base64;sys.path.insert(0,'tools');from analysis_fixtures import cases;print(base64.b64encode(cases()['benign'][0]).decode())"))
    external, page_errors = [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='chrome', headless=False, chromium_sandbox=True)
        context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
        page = context.new_page()
        context.on('request', lambda r: external.append('external') if not r.url.startswith(ORIGIN + '/') else None)
        page.on('pageerror', lambda _: page_errors.append('javascript_error'))

        def screenshot(name, *, full=False):
            path = '.runtime/' + args.screenshot_prefix + '-' + name + '.png'
            page.screenshot(path=str(ROOT / path), full_page=full)
            SCREENSHOTS.append(path)

        def data(path):
            response = context.request.get(ORIGIN + path)
            require(response.status == 200, 'API_READ_FAILED')
            return response.json().get('data', response.json())

        def post(path, method='POST', body=None):
            csrf = data('/session')['csrf']
            return context.request.fetch(ORIGIN + path, method=method, data=body, headers={'Origin': ORIGIN, 'X-CSRF-Token': csrf})

        STAGE = 'pairing and keyboard'
        page.goto(ORIGIN + '/pair')
        screenshot('pair-desktop')
        page.set_viewport_size({'width': 375, 'height': 900})
        checked(page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'PAIRING_MOBILE_NO_OVERFLOW')
        screenshot('pair-mobile', full=True)
        page.set_viewport_size({'width': 1440, 'height': 1000})
        page.keyboard.press('Tab')
        checked(page.get_by_role('link', name='Skip to content').evaluate('(e) => e === document.activeElement'), 'KEYBOARD_SKIP_LINK')
        page.keyboard.press('Enter')
        checked(page.locator('#main').evaluate('(e) => e === document.activeElement'), 'SKIP_FOCUSES_MAIN')
        page.get_by_label('Pairing code').fill('incorrect-synthetic-code')
        page.get_by_role('button', name='Connect browser', exact=True).click()
        page.locator('#feedback.error').wait_for()
        checked('Diagnostic' in page.locator('#feedback').inner_text() and 'code' in page.locator('#feedback').inner_text().lower(), 'PAIRING_ACTIONABLE_ERROR')
        code = pairing_code()
        page.get_by_label('Pairing code').fill(code)
        page.get_by_role('button', name='Connect browser', exact=True).click()
        page.wait_for_url(ORIGIN + '/')
        del code
        checked(data('/session').get('csrf') is not None, 'FRESH_SESSION_DASHBOARD')

        STAGE = 'shell and navigation'
        checked(page.get_by_role('navigation', name='Main').get_by_role('link', name='Overview', exact=True).get_attribute('aria-current') == 'page', 'NAVIGATION_CURRENT_PAGE')
        screenshot('overview-desktop')
        contrasts = {selector: contrast(page, selector) for selector in ['.eyebrow', '.stat small', '.sidebar nav a', '.brand small', '.page-heading .button']}
        checked(all(ratio >= 4.5 for ratio in contrasts.values()), 'SAMPLED_TEXT_CONTRAST_AA')
        page.get_by_role('button', name='Collapse sidebar').click()
        checked(page.locator('body').evaluate('(e) => e.classList.contains("collapsed")'), 'SIDEBAR_COLLAPSES')
        page.get_by_role('button', name='Expand sidebar').click()
        for title, path in [('New investigation', '/new'), ('Saved reports', '/history'), ('Settings', '/settings'), ('Diagnostics', '/diagnostics')]:
            page.get_by_role('navigation', name='Main').get_by_role('link', name=title, exact=True).click()
            checked(page.url == ORIGIN + path and page.locator('h1').is_visible(), 'NAV_' + title.upper().replace(' ', '_'))
        checked(page.get_by_role('heading', name='Analyzer availability').is_visible(), 'ANALYZERS_VISIBLE')
        page.goto(ORIGIN + '/new')
        page.get_by_label('Email file (.eml)').set_input_files({'name': 'invalid.txt', 'mimeType': 'text/plain', 'buffer': b'inert'})
        page.locator('#feedback.error').wait_for()
        checked('nonempty .eml' in page.locator('#feedback').inner_text(), 'FILE_TYPE_ERROR')
        screenshot('new-desktop')

        STAGE = 'report, history and export'
        case = next(c for c in analysis['cases'] if c['fixture'] == 'suspicious')
        run_id = case['run_id']
        page.goto(ORIGIN + '/runs/' + run_id + '/report')
        report = data('/api/v1/runs/' + run_id + '/report')
        checked(page.get_by_role('heading', name='Findings', exact=True).is_visible() and page.get_by_role('heading', name='Email metadata', exact=True).is_visible(), 'WORKSPACE_FINDINGS_METADATA')
        checked(page.locator('main a[href^="http"], main iframe, main object, main embed, main img').count() == 0, 'NO_ACTIVE_OR_REMOTE_REPORT_CONTENT')
        screenshot('report-desktop')
        with page.expect_download() as download:
            page.get_by_role('link', name='Export JSON snapshot').click()
        downloaded = json.loads(Path(download.value.path()).read_text())
        checked(downloaded == report, 'EXPORT_EXACT_IMMUTABLE_SNAPSHOT')
        page.get_by_role('button', name='Save report', exact=True).click()
        page.locator('#feedback').filter(has_text='Saved until').wait_for()
        checked(True, 'SAVE_REPORT')
        checked(page.locator('.retention').inner_text().startswith('Saved report'), 'SAVE_UPDATES_RETENTION_VISIBILITY')
        page.goto(ORIGIN + '/history')
        page.get_by_label('Search IDs').fill(run_id)
        page.get_by_role('button', name='Apply filters').click()
        checked(page.locator('tbody tr').count() == 1 and run_id in page.locator('tbody a').get_attribute('href'), 'HISTORY_SEARCH')
        page.get_by_role('combobox', name='Concern', exact=True).select_option('high')
        page.get_by_role('button', name='Apply filters').click()
        checked('No investigations match' in page.locator('tbody').inner_text(), 'FILTER_EMPTY_STATE')
        screenshot('history-empty-desktop')
        page.goto(ORIGIN + '/missing-product-view')
        checked(page.get_by_role('heading', name='This view is unavailable').is_visible(), 'ERROR_RECOVERY_PAGE')

        STAGE = 'mobile and reduced motion'
        page.set_viewport_size({'width': 375, 'height': 900})
        for suffix in ['/', '/new', '/history', '/settings', '/runs/' + run_id + '/report']:
            page.goto(ORIGIN + suffix)
            checked(page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'MOBILE_NO_OVERFLOW_' + ('REPORT' if '/runs/' in suffix else suffix.strip('/').upper() or 'OVERVIEW'))
            screenshot(('report' if '/runs/' in suffix else suffix.strip('/') or 'overview') + '-mobile', full=True)
        page.get_by_role('button', name='Menu', exact=True).click()
        checked(page.get_by_role('button', name='Menu', exact=True).get_attribute('aria-expanded') == 'true' and page.locator('#sidebar').bounding_box()['x'] >= 0, 'MOBILE_NAV_OPENS')
        page.keyboard.press('Escape')
        checked(page.get_by_role('button', name='Menu', exact=True).evaluate('(e) => e === document.activeElement') and page.locator('#sidebar').evaluate('(e) => e.inert'), 'MOBILE_ESCAPE_FOCUS_AND_HIDDEN_NAV')
        checked(page.locator('.sidebar').evaluate('(e) => getComputedStyle(e).transitionDuration') == '0s', 'REDUCED_MOTION')
        page.set_viewport_size({'width': 820, 'height': 1180})
        page.goto(ORIGIN + '/new')
        checked(page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'TABLET_NO_OVERFLOW')
        screenshot('new-tablet', full=True)
        page.set_viewport_size({'width': 1440, 'height': 1000})

        STAGE = 'retention settings and preserved-source workflow'
        original = data('/api/v1/settings')
        try:
            page.goto(ORIGIN + '/settings')
            page.locator('[name="preserved"]').fill('2')
            page.get_by_role('button', name='Save settings').click()
            page.locator('#feedback').filter(has_text='Settings saved').wait_for()
            checked(data('/api/v1/settings')['preserved_evidence_retention_days'] == 2, 'SETTINGS_ACTUAL_REVISION_UPDATE')
            screenshot('settings-desktop')
            page.goto(ORIGIN + '/new')
            # Actual drag-and-drop, using in-memory synthetic bytes only.
            page.locator('#drop-zone').evaluate('''(element, bytes) => {
              const transfer = new DataTransfer();
              transfer.items.add(new File([new Uint8Array(bytes)], 'synthetic-preserved.eml', {type:'message/rfc822'}));
              element.dispatchEvent(new DragEvent('drop', {dataTransfer:transfer,bubbles:true,cancelable:true}));
            }''', list(raw))
            checked(page.locator('#email-file').evaluate('(e) => e.files.length') == 1, 'DRAG_DROP_FILE')
            page.locator('#preserve').check()
            page.get_by_role('button', name='Start investigation').click()
            page.wait_for_url(re.compile(r'/runs/run_[a-f0-9-]+$'), timeout=15000)
            page.locator('#run-status').wait_for()
            checked(page.locator('#state').inner_text() in {'awaiting_input','receiving','queued','running','finalizing','completed'}, 'REAL_LIFECYCLE_PROGRESS')
            screenshot('progress-desktop')
            page.wait_for_url(re.compile(r'/runs/run_[a-f0-9-]+/report$'), timeout=60000)
            created_run = page.url.split('/')[-2]
            created_report = data('/api/v1/runs/' + created_run + '/report')
            inv_id = created_report['investigation_id']
            page.get_by_role('button', name='Reanalyze preserved source').click()
            page.wait_for_url(re.compile(r'/runs/run_[a-f0-9-]+/report$'), timeout=60000)
            # A matching old URL also satisfies wait_for_url; require a new run.
            page.wait_for_function('(old) => location.pathname !== old && location.pathname.endsWith("/report")', arg='/runs/' + created_run + '/report', timeout=60000)
            checked(data('/api/v1/runs/' + created_run + '/report')['snapshot_sha256'] == created_report['snapshot_sha256'], 'REANALYSIS_PRESERVES_OLD_SNAPSHOT')
            page.get_by_role('button', name='Delete investigation', exact=True).click()
            dialog = page.get_by_role('dialog', name='Delete investigation?')
            dialog.wait_for()
            checked(dialog.get_by_role('button', name='Keep investigation').evaluate('(e) => e === document.activeElement'), 'DELETE_SAFE_INITIAL_FOCUS')
            for _ in range(4):
                page.keyboard.press('Tab')
                require(dialog.evaluate('(e) => e.contains(document.activeElement)'), 'DELETE_MODAL_FOCUS_ESCAPE')
            for _ in range(4):
                page.keyboard.press('Shift+Tab')
                require(dialog.evaluate('(e) => e.contains(document.activeElement)'), 'DELETE_MODAL_REVERSE_FOCUS_ESCAPE')
            checked(True, 'DELETE_DIALOG_KEYBOARD_FOCUS_CONTAINED')
            page.keyboard.press('Escape')
            checked(page.get_by_role('button', name='Delete investigation', exact=True).evaluate('(e) => e === document.activeElement'), 'DELETE_CANCEL_RESTORES_FOCUS')
            checked(data('/api/v1/investigations/' + inv_id)['id'] == inv_id, 'DELETE_CANCEL_PRESERVES_DATA')
            page.get_by_role('button', name='Delete investigation', exact=True).click()
            page.get_by_role('dialog').get_by_role('button', name='Delete investigation', exact=True).click()
            page.wait_for_url(ORIGIN + '/')
            checked(context.request.get(ORIGIN + '/api/v1/investigations/' + inv_id).status == 404, 'CONFIRMED_DELETE_OWN_SYNTHETIC_INVESTIGATION')
            STAGE = 'cancellation'
            page.goto(ORIGIN + '/new')
            page.get_by_label('Email file (.eml)').set_input_files({'name': 'synthetic-cancel.eml', 'mimeType': 'message/rfc822', 'buffer': raw})
            page.get_by_role('button', name='Start investigation').click()
            page.wait_for_url(re.compile(r'/runs/run_[a-f0-9-]+$'), timeout=15000)
            cancel_run = page.url.split('/')[-1]
            page.get_by_role('button', name='Cancel investigation').click()
            page.wait_for_url(ORIGIN + '/runs/' + cancel_run + '/report', timeout=60000)
            cancelled = data('/api/v1/runs/' + cancel_run + '/report')
            checked(cancelled['run_state'] == 'cancelled' and cancelled['assessment']['concern'] == 'undetermined', 'ACTUAL_CANCELLATION_AND_UNDETERMINED_ASSESSMENT')
            require(post('/api/v1/investigations/' + cancelled['investigation_id'], 'DELETE').status == 202, 'CANCEL_FIXTURE_CLEANUP')
        finally:
            current = data('/api/v1/settings')
            restored = post('/api/v1/settings', 'PATCH', {'schema_version': '1.0.0', 'expected_revision': current['revision'], 'saved_report_retention_days': original['saved_report_retention_days'], 'preserved_evidence_retention_days': original['preserved_evidence_retention_days']})
            checked(restored.status == 200, 'ORIGINAL_RETENTION_RESTORED')
        page.goto(ORIGIN + '/settings')
        page.get_by_role('button', name='Disconnect this browser').click()
        page.wait_for_url(ORIGIN + '/pair')
        checked(context.request.get(ORIGIN + '/session').status == 401, 'DISCONNECT_REVOKES_SESSION')
        checked(not external, 'NO_EXTERNAL_BROWSER_REQUESTS')
        checked(not page_errors, 'NO_JAVASCRIPT_ERRORS')
        output = {'all_passed': True, 'image': installation()['image'], 'browser': 'Chrome ' + browser.version, 'headed': True, 'sandbox_enabled': True, 'synthetic_only': True, 'checks': CHECKS, 'screenshots_local': SCREENSHOTS, 'sampled_text_contrast': contrasts, 'external_requests': len(external), 'javascript_errors': len(page_errors), 'formal_accessibility_certification': False}
        browser.close()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as stream:
        json.dump(output, stream, indent=2); stream.write('\n')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Keep a separate failed result without exception/form contents.
        import sys
        report_arg = sys.argv[sys.argv.index('--report') + 1] if '--report' in sys.argv else None
        if report_arg and not Path(report_arg).exists():
            Path(report_arg).parent.mkdir(parents=True, exist_ok=True)
            with Path(report_arg).open('x') as stream:
                json.dump({'all_passed': False, 'stage': STAGE, 'error_type': type(error).__name__, 'checks': CHECKS, 'screenshots_local': SCREENSHOTS}, stream, indent=2)
        print('PRODUCT_BROWSER_FAILED: ' + STAGE + ' ' + type(error).__name__, flush=True)
        raise SystemExit(1) from None
