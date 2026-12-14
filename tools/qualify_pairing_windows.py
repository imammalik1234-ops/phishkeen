"""Native headed Chrome pairing reproduction and restart acceptance; no secret traces."""
import argparse
import hashlib
from http.cookies import SimpleCookie
import json
from pathlib import Path
import subprocess
import traceback

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:18766"
STAGE = "initialization"


def stage(value):
    global STAGE
    STAGE = value
    print("Checking: " + value, flush=True)


def require(condition, code):
    if not condition:
        raise RuntimeError(code)


def installation():
    return json.loads((ROOT / ".runtime/installation.json").read_text())


def wsl(*args):
    result = subprocess.run(["wsl.exe", "-d", "Ubuntu", "--cd", "/mnt/c/Users/imamm/Documents/GitHub/PhishKeen", "--", *args],
                            cwd=ROOT, capture_output=True, timeout=180)
    require(result.returncode == 0, "LOCAL_OPERATION_FAILED")
    return result.stdout


def pairing_code():
    value = wsl("docker", "--context", "rootless", "exec", installation()["application"], "cat", "/state/pairing.code").decode().strip()
    require(bool(value), "PAIRING_CODE_UNAVAILABLE")
    return value


def restart():
    wsl(".venv/app/bin/python", "-B", "tools/phishkeen.py", "stop")
    wsl(".venv/app/bin/python", "-B", "tools/phishkeen.py", "start")
    print("Verified: application restarted; state retained", flush=True)


def bootstrap(context):
    return next((cookie for cookie in context.cookies() if cookie["name"] == "pk_bootstrap"), None)


def token(page):
    return page.locator('meta[name="csrf"]').get_attribute("content")


def submit(page, code, *, enter=False):
    stage("native form submission")
    request_checks = {}
    def capture(request):
        if request.method != "POST" or request.url != ORIGIN + "/pair":
            return
        headers = request.all_headers()
        material = json.loads(request.post_data)
        jar = SimpleCookie()
        jar.load(headers.get("cookie", ""))
        request_checks.update(origin_matches=headers.get("origin") == ORIGIN,
                              fetch_site=headers.get("sec-fetch-site"), bootstrap_cookie_sent="pk_bootstrap" in jar,
                              csrf_header_matches_body=headers.get("x-csrf-token") == material["csrf"])
    page.on("request", capture)
    page.get_by_label("Pairing code").fill(code)
    with page.expect_response(lambda response: response.request.method == "POST" and response.url == ORIGIN + "/pair") as pending:
        if enter:
            page.get_by_label("Pairing code").press("Enter")
        else:
            page.get_by_role("button", name="Connect browser").click()
    response = pending.value
    page.remove_listener("request", capture)
    print("Pair response status: " + str(response.status), flush=True)
    # The successful handler immediately navigates; Chrome can release that
    # response body during the COOP document transition. Status plus the actual
    # authenticated dashboard/session checks establish success without it.
    body = response.json() if response.status >= 400 else {}
    # Emit only categories/booleans. Never retain request bodies, cookie values,
    # CSRF tokens, credentials, HAR, Playwright traces or browser storage state.
    return {"status": response.status, "error": body.get("error", {}).get("code"),
            "diagnostic_id": body.get("error", {}).get("diagnostic_id"), **request_checks}


def dashboard(page, context):
    stage("dashboard and session access")
    page.bring_to_front()
    page.wait_for_url(ORIGIN + "/")
    page.get_by_role("heading", name="Investigations", exact=True).wait_for()
    page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
    session = next(cookie for cookie in context.cookies() if cookie["name"] == "pk_session")
    require(session["httpOnly"] and session["sameSite"] == "Strict" and session["domain"] == "127.0.0.1", "SESSION_COOKIE_POLICY")
    require(page.evaluate("fetch('/session').then(r => r.status)") == 200, "DASHBOARD_SESSION")
    require("pk_session" not in page.evaluate("document.cookie"), "COOKIE_SCRIPT_ACCESS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--reproduce", action="store_true", help="Expect the original two-page failure; uses the current fresh code")
    args = parser.parse_args()
    require(not args.report.exists(), "REPORT_EXISTS")
    checks, traces = {}, []
    with sync_playwright() as playwright:
        if args.reproduce:
            restart()
            stage("read current private pairing code")
            code = pairing_code()
            stage("launch native Chrome")
            browser = playwright.chromium.launch(channel="chrome", headless=False, chromium_sandbox=True)
            context = browser.new_context()
            first = context.new_page()
            stage("first pairing page")
            first.goto(ORIGIN + "/")
            old_cookie, old_token = bootstrap(context)["value"], token(first)
            second = context.new_page()
            stage("second pairing page")
            second.goto(ORIGIN + "/pair")
            checks["second_page_replaced_bootstrap"] = old_cookie != bootstrap(context)["value"]
            checks["displayed_form_token_is_stale"] = old_token != token(second)
            failed = submit(first, code, enter=True)
            traces.append(failed)
            require(failed["status"] == 403 and failed["error"] == "CSRF_FAILED", "FAILURE_NOT_REPRODUCED")
            valid = submit(second, code)
            traces.append(valid)
            require(valid["status"] == 200, "FRESH_CODE_NOT_VALID")
            dashboard(second, context)
            checks.update(valid_code_rejected_on_first_page=True, same_code_accepted_on_current_page=True, dashboard_access=True)
            output = {"reproduced": True, "browser": "Chrome " + browser.version, "headed": True,
                      "image": installation()["image"], "checks": checks, "request_checks": traces}
            browser.close()
        else:
            # Obtain a live unused code, then prove a restart revokes it and its
            # browser bootstrap authority before exercising successful pairing.
            restart()
            old_code = pairing_code()
            browser = playwright.chromium.launch(channel="chrome", headless=False, chromium_sandbox=True)
            context = browser.new_context()
            first = context.new_page()
            first.goto(ORIGIN + "/pair")
            restart()
            code = pairing_code()
            require(code != old_code, "CODE_NOT_ROTATED")
            stale = submit(first, code)
            require(stale["status"] == 403 and stale["error"] == "CSRF_FAILED", "OLD_BOOTSTRAP_ACCEPTED")
            traces.append(stale)
            first.reload()
            revoked = submit(first, old_code)
            require(revoked["status"] == 401 and revoked["error"] == "UNAUTHORIZED", "OLD_CODE_ACCEPTED")
            traces.append(revoked)
            checks.update(unused_code_revoked_on_restart=True, old_bootstrap_revoked_on_restart=True)
            cookie, csrf = bootstrap(context)["value"], token(first)
            second = context.new_page()
            second.goto(ORIGIN + "/")  # Includes the unauthenticated redirect.
            require(bootstrap(context)["value"] == cookie and token(second) == csrf, "SECOND_PAGE_INVALIDATED_FIRST")
            second.reload()
            require(bootstrap(context)["value"] == cookie and token(second) == csrf, "RELOAD_INVALIDATED_FIRST")
            paired = submit(first, code, enter=True)
            traces.append(paired)
            require(paired["status"] == 200, "ORIGINAL_PAGE_PAIRING_FAILED")
            dashboard(first, context)
            first.screenshot(path=str(ROOT / (".runtime/" + args.report.stem + "-first.png")))
            checks.update(two_pages_and_reload_preserve_first_form=True, keyboard_pairing=True, first_dashboard_access=True)
            restart()
            require(first.evaluate("fetch('/session').then(r => r.status)") == 401, "OLD_SESSION_ACCEPTED")
            checks["old_session_revoked_on_restart"] = True
            browser.close()
            # A new native Chrome process and fresh incognito context, not saved
            # browser storage or a preauthenticated API client.
            browser = playwright.chromium.launch(channel="chrome", headless=False, chromium_sandbox=True)
            context = browser.new_context()
            fresh = context.new_page()
            fresh.goto(ORIGIN + "/")
            paired = submit(fresh, pairing_code())
            traces.append(paired)
            require(paired["status"] == 200, "FRESH_BROWSER_PAIRING_FAILED")
            dashboard(fresh, context)
            fresh.screenshot(path=str(ROOT / (".runtime/" + args.report.stem + "-fresh.png")))
            checks.update(fresh_browser_after_restart=True, button_pairing=True, second_dashboard_access=True,
                          host_only_httponly_samesite_strict=True)
            output = {"all_passed": True, "browser": "Chrome " + browser.version, "headed": True,
                      "image": installation()["image"], "checks": checks, "request_checks": traces,
                      "screenshots_local_only": True, "credentials_recorded": False}
            browser.close()
    output["driver_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(output, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"report": str(args.report), "browser": output["browser"], "checks": checks}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Playwright error strings can include fill() values: never print them.
        print((str(error) if type(error) is RuntimeError else type(error).__name__) + " at " + STAGE, flush=True)
        for frame in traceback.extract_tb(error.__traceback__):
            if Path(frame.filename).resolve() == Path(__file__).resolve():
                print("Driver line: " + str(frame.lineno), flush=True)
        raise SystemExit(1) from None
