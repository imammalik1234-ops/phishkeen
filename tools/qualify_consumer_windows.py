"""Native Chrome review of synthetic consumer journeys; no credential traces."""
import argparse
import json
from pathlib import Path
import re

from playwright.sync_api import sync_playwright
from qualify_pairing_windows import ROOT, ORIGIN, pairing_code, require, installation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    require(not args.report.exists(), 'REPORT_EXISTS')
    checks, screenshots, external, errors = [], [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='chrome', headless=False, chromium_sandbox=True)
        context = browser.new_context(viewport={'width': 1440, 'height': 1000}, reduced_motion='reduce')
        page = context.new_page()
        context.on('request', lambda r: external.append(True) if not r.url.startswith(ORIGIN + '/') else None)
        page.on('pageerror', lambda _: errors.append(True))
        page.goto(ORIGIN + '/pair')
        code = pairing_code()
        page.get_by_label('Pairing code').fill(code)
        page.get_by_role('button', name='Connect browser', exact=True).click()
        page.wait_for_url(ORIGIN + '/')
        del code
        for width in (1440, 820, 375):
            page.set_viewport_size({'width': width, 'height': 1000})
            for route, label in (('/', 'home'), ('/new', 'email'), ('/url', 'url'),
                                 ('/examples/account-pressure', 'example'), ('/learn', 'guide')):
                page.goto(ORIGIN + route)
                require(page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'DOCUMENT_OVERFLOW')
                require(page.locator('h1').count() == 1, 'PAGE_HEADING')
                filename = f'.runtime/product-redesign-b1-{label}-{width}.png'
                page.screenshot(path=str(ROOT / filename), full_page=True)
                screenshots.append(filename)
                checks.append(f'{label}_{width}_no_overflow')
        page.set_viewport_size({'width': 1440, 'height': 1000})
        for slug in ('team-update', 'account-pressure', 'link-mismatch', 'missing-context'):
            page.goto(ORIGIN + '/examples/' + slug)
            require('not an analysis of your content' in page.locator('.demo-label').inner_text().lower(), 'DEMO_LABEL')
            require(page.get_by_role('button', name='Save report', exact=True).count() == 0, 'DEMO_SAVE_CONTROL')
            checks.append(slug + '_explicit_demo')
        page.goto(ORIGIN + '/url')
        before_url = page.url
        requests = []
        # Chrome may lazily request its fixed favicon after the page load event.
        # That request contains no form data; every other request is rejected.
        page.on('request', lambda r: requests.append(r.method == 'GET' and r.url == ORIGIN + '/assets/mark.svg'))
        for value in ('javascript:alert(1)', 'https://portal.example.test/review',
                      'https://portal.example.test/<script>window.__pk_xss=1</script>'):
            page.get_by_label('URL to examine').fill(value)
            page.locator('#url-form button').click()
            require(page.locator('#url-result').is_visible(), 'URL_FEEDBACK')
            if value.startswith('https:'):
                require('Threat assessment not performed' in page.locator('#url-result-title').inner_text(), 'URL_FALSE_ASSESSMENT')
                require(page.locator('#url-entered').inner_text() == value, 'URL_INERT_TEXT')
            else:
                require('complete HTTP' in page.locator('#url-result-title').inner_text(), 'URL_INVALID_FORMAT')
            require(page.evaluate('typeof window.__pk_xss') == 'undefined', 'URL_SCRIPT_EXECUTED')
        require(all(requests) and page.url == before_url, 'URL_TRANSMITTED_OR_NAVIGATED')
        require(page.evaluate('Object.keys(sessionStorage).length + Object.keys(localStorage).length') == 0, 'URL_STORED')
        page.reload()
        require(page.get_by_label('URL to examine').input_value() == '', 'URL_RETAINED')
        require(not external and not errors, 'BROWSER_NETWORK_OR_SCRIPT_ERROR')
        checks.extend(['url_invalid_format', 'url_format_only', 'url_inert_markup', 'url_no_requests',
                       'url_no_storage', 'url_no_navigation', 'url_cleared_on_reload', 'no_external_requests'])
        report = {'all_passed': True, 'browser': 'Chrome ' + browser.version, 'headed': True,
                  'sandbox_enabled': True, 'image': installation()['image'], 'checks': checks,
                  'screenshots_local': screenshots, 'credentials_recorded': False}
        browser.close()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print('Verified consumer Chrome checks: ' + str(len(checks)), flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Browser exceptions can contain filled fields: never print them.
        code = str(error) if type(error) is RuntimeError and re.fullmatch(r'[A-Z_]+', str(error)) else type(error).__name__
        print('CONSUMER_BROWSER_FAILED: ' + code, flush=True)
        raise SystemExit(1) from None
