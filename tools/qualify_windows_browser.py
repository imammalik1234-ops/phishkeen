"""Native Windows Chrome qualification; pairing material stays in process memory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
ORIGIN="http://127.0.0.1:18766"
RAW=(b"Subject: inert <script>window.__pk_xss=1</script>\r\n"
     b"From: fixture@example.test\r\nMIME-Version: 1.0\r\n"
     b"Content-Type: multipart/alternative; boundary=inert\r\n\r\n"
     b"--inert\r\nContent-Type: text/plain\r\n\r\nHarmless fixture.\r\n"
     b"--inert\r\nContent-Type: text/html\r\n\r\n<img src=https://example.invalid/remote>\r\n--inert--\r\n")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--previous-report",type=Path)
    args=parser.parse_args()
    if args.report.exists():raise RuntimeError("REPORT_EXISTS")
    value=json.loads((ROOT/".runtime/installation.json").read_text())
    process=subprocess.run(["wsl.exe","-d","Ubuntu","--cd","/mnt/c/Users/imamm/Documents/GitHub/PhishKeen","--",".venv/app/bin/python","-B","tools/phishkeen.py","pair-code"],capture_output=True,timeout=30)
    if process.returncode:raise RuntimeError("PAIRING_CODE_UNAVAILABLE")
    code=process.stdout.decode().strip()
    external=[]
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch(channel="chrome",headless=True,chromium_sandbox=True)
        context=browser.new_context(viewport={"width":1440,"height":1000})
        page=context.new_page()
        page.on("request",lambda request:external.append("external") if not request.url.startswith(ORIGIN+"/") else None)
        page.goto(ORIGIN+"/pair")
        page.get_by_label("Pairing code").fill(code)
        page.get_by_role("button",name="Connect browser").click()
        page.wait_for_url(ORIGIN+"/")
        del code
        if args.previous_report:
            old=json.loads(args.previous_report.read_text())
            response=context.request.get(ORIGIN+"/api/v1/runs/"+old["run_id"]+"/report")
            if response.status!=200 or response.json()["data"]["snapshot_sha256"]!=old["snapshot_sha256"]:
                raise RuntimeError("RESTART_SNAPSHOT_IDENTITY")
        page.locator("nav").get_by_role("link",name="New investigation").click()
        page.locator("#email-file").set_input_files({"name":"synthetic.eml","mimeType":"message/rfc822","buffer":RAW})
        started=time.monotonic()
        page.get_by_role("button",name="Start investigation").click()
        page.wait_for_url(re.compile(r"/runs/run_[a-f0-9-]+/report$"),timeout=60000)
        seconds=round(time.monotonic()-started,3)
        run_id=page.url.split("/")[-2]
        report=context.request.get(ORIGIN+"/api/v1/runs/"+run_id+"/report").json()["data"]
        if report["run_state"]!="completed" or report["assessment"]["concern"]!="none_detected":raise RuntimeError("BROWSER_REPORT_OUTCOME")
        if report["graph"]["objects"][0]["sha256"]!=hashlib.sha256(RAW).hexdigest():raise RuntimeError("BROWSER_INPUT_IDENTITY")
        page.get_by_role("button",name="Save report",exact=True).click()
        page.locator("#feedback").filter(has_text="Saved until").wait_for(timeout=10000)
        page.screenshot(path=str(ROOT/".runtime/browser-report.png"),full_page=True)
        page.get_by_role("link",name=re.compile(r"^mime_part · ")).first.click()
        if "<script>window.__pk_xss=1</script>" not in page.locator("pre").last.text_content():raise RuntimeError("BROWSER_INERT_TEXT")
        if page.evaluate("typeof window.__pk_xss")!="undefined" or external:raise RuntimeError("BROWSER_ACTIVE_EMAIL")
        page.locator("nav").get_by_role("link",name="Saved reports").click()
        if report["investigation_id"] not in page.locator("main").text_content():raise RuntimeError("BROWSER_HISTORY")
        output={"platform":"Windows","browser":"Chrome "+browser.version,"pairing":True,"upload_to_report":True,
                "saved_history":True,"selected_inventory":"completed","concern":report["assessment"]["concern"],"input_sha256":hashlib.sha256(RAW).hexdigest(),
                "run_id":run_id,"snapshot_sha256":report["snapshot_sha256"],"image":value["image"],"seconds":seconds,
                "active_email_blocked":True,"external_page_requests":len(external),"saved_report_after_restart":args.previous_report is not None}
        browser.close()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    with args.report.open("x") as stream:json.dump(output,stream,indent=2);stream.write("\n")
    print(json.dumps({"passed":True,"browser":output["browser"],"seconds":seconds,"report":str(args.report)},indent=2))


if __name__=="__main__":
    try:main()
    except Exception as error:
        print(str(error) if type(error) is RuntimeError else type(error).__name__,file=sys.stderr)
        raise SystemExit(1) from None
