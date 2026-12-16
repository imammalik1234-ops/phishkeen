"""Headed native Chrome analysis/evidence acceptance; no credential traces."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import time

from playwright.sync_api import sync_playwright
from qualify_pairing_windows import ROOT, ORIGIN, installation, pairing_code, require, wsl

STAGE = "initialization"
REPORT = None
ROWS = []


def main():
    global STAGE, REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--screenshot-prefix", default="batch3", help="Local screenshot namespace; use a new prefix to preserve prior captures")
    args = parser.parse_args()
    require(re.fullmatch(r"[a-z0-9-]{1,64}", args.screenshot_prefix), "SCREENSHOT_PREFIX_INVALID")
    require(not args.report.exists(), "REPORT_EXISTS")
    REPORT = args.report
    fixture_program = "import sys,json,base64; sys.path.insert(0,'tools'); from analysis_fixtures import cases; print(json.dumps({k:{'raw':base64.b64encode(v[0]).decode(),'state':v[1],'concern':v[2]} for k,v in cases().items()}))"
    fixtures = json.loads(wsl(".venv/app/bin/python", "-B", "-c", fixture_program))
    rows, external = ROWS, []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=False, chromium_sandbox=True)
        context = browser.new_context(viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        page.on("request", lambda r: external.append("external") if not r.url.startswith(ORIGIN + "/") else None)
        STAGE = "pairing"
        page.goto(ORIGIN + "/pair")
        code = pairing_code()
        page.get_by_label("Pairing code").fill(code)
        page.get_by_role("button", name="Connect browser").click()
        page.wait_for_url(ORIGIN + "/")
        del code
        require(context.request.get(ORIGIN + "/session").status == 200, "DASHBOARD_UNAUTHORIZED")
        old = json.loads((ROOT / "reports/batch2/container-workflow.json").read_text())
        old_response = context.request.get(ORIGIN + "/api/v1/runs/" + old["run_id"] + "/report")
        require(old_response.status == 200 and old_response.json()["data"]["snapshot_sha256"] == old["snapshot_sha256"], "HISTORICAL_SNAPSHOT_CHANGED")
        for name in ("benign", "suspicious", "qr", "executable"):
            STAGE = name
            fixture = fixtures[name]
            raw = base64.b64decode(fixture["raw"])
            page.goto(ORIGIN + "/new")
            page.get_by_label("Email file (.eml)").set_input_files({"name": "synthetic-" + name + ".eml", "mimeType": "message/rfc822", "buffer": raw})
            started = time.monotonic()
            page.get_by_role("button", name="Start investigation").click()
            page.wait_for_url(re.compile(r"/runs/run_[a-f0-9-]+/report$"), timeout=60000)
            run_id = page.url.split("/")[-2]
            report = context.request.get(ORIGIN + "/api/v1/runs/" + run_id + "/report").json()["data"]
            require(report["run_state"] == fixture["state"] and report["assessment"]["concern"] == fixture["concern"], "BROWSER_ASSESSMENT")
            require(report["graph"]["objects"][0]["sha256"] == hashlib.sha256(raw).hexdigest(), "BROWSER_INPUT_IDENTITY")
            require(page.get_by_role("heading", name="Concern: " + fixture["concern"]).is_visible(), "ASSESSMENT_NOT_VISIBLE")
            require("Absence of indicators does not establish safety" in page.locator("main").inner_text(), "SAFETY_NOTICE_MISSING")
            if report["findings"]:
                evidence_id = report["findings"][0]["evidence_ids"][0]
                page.get_by_role("link", name="Inspect supporting evidence: " + evidence_id).first.click()
                require(page.get_by_role("heading", name="Evidence metadata").is_visible(), "FINDING_LINK_BROKEN")
                require(page.get_by_role("link", name="Parent evidence:", exact=False).count() > 0, "PROVENANCE_LINK_MISSING")
            for representation in ({"decoded_text", "extracted_url"} if name == "suspicious" else {"qr_payload", "raster_image"} if name == "qr" else {"decoded_bytes"}):
                node = next(e for e in report["graph"]["evidence"] if e["representation"] == representation)
                page.goto(ORIGIN + "/runs/" + run_id + "/evidence/" + node["id"])
                if representation in {"raster_image", "decoded_bytes"}:
                    require("Binary evidence retained" in page.locator("main").inner_text() and page.locator("main img").count() == 0, "BINARY_RENDERED")
                else:
                    require(page.get_by_role("heading", name="Inert evidence text").is_visible(), "TEXT_PREVIEW_MISSING")
                    if name == "suspicious" and representation == "decoded_text":
                        require("<script>window.__pk_xss=1</script>" in page.locator("pre").last.inner_text(), "ESCAPED_TEXT_MISSING")
                require(page.evaluate("typeof window.__pk_xss") == "undefined", "EMAIL_SCRIPT_EXECUTED")
            page.goto(ORIGIN + "/runs/" + run_id + "/report")
            page.get_by_role("button", name="Save report", exact=True).click()
            page.locator("#feedback").filter(has_text="Saved until").wait_for(timeout=10000)
            screenshot = ".runtime/" + args.screenshot_prefix + "-" + name + ".png"
            page.screenshot(path=str(ROOT / screenshot), full_page=True)
            page.set_viewport_size({"width": 375, "height": 900})
            require(page.evaluate("document.documentElement.scrollWidth <= innerWidth"), "MOBILE_DOCUMENT_OVERFLOW")
            page.set_viewport_size({"width": 1440, "height": 1000})
            rows.append({"fixture": name, "run_id": run_id, "snapshot_sha256": report["snapshot_sha256"],
                         "concern": fixture["concern"], "state": fixture["state"], "finding_evidence_links": True,
                         "inert_previews": True, "saved": True, "mobile_no_overflow": True,
                         "seconds": round(time.monotonic() - started, 3), "screenshot_local": screenshot})
            print("Verified native Chrome: " + name, flush=True)
        require(not external, "EXTERNAL_PAGE_REQUEST")
        output = {"all_passed": True, "fixture_only": True, "image": installation()["image"],
                  "browser": "Chrome " + browser.version, "headed": True, "sandbox_enabled": True,
                  "cases": rows, "external_page_requests": len(external), "historical_snapshot_unchanged": True}
        browser.close()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x") as stream:
        json.dump(output, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Playwright exception strings can include filled form values.
        if REPORT is not None and not REPORT.exists():
            REPORT.parent.mkdir(parents=True, exist_ok=True)
            with REPORT.open("x") as stream:
                json.dump({"all_passed": False, "stage": STAGE, "error_type": type(error).__name__, "cases": ROWS}, stream, indent=2)
                stream.write("\n")
        print("BROWSER_QUALIFICATION_FAILED: " + STAGE + " " + type(error).__name__, flush=True)
        raise SystemExit(1) from None
