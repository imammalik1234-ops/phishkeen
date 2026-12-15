"""Existing-installation native Chrome acceptance, including actual ten-minute expiry."""
import argparse
import hashlib
import json
from pathlib import Path
import time

from playwright.sync_api import sync_playwright
from qualify_pairing_windows import ROOT, ORIGIN, dashboard, installation, pairing_code, require, restart, submit, wsl


def status():
    reply=json.loads(wsl("docker","--context","rootless","exec",installation()["application"],"python","-B","-m","phishkeen_app.operator","status"))
    require(reply["ok"] and "code" not in reply["data"],"PRIVATE_STATUS_CONTAINS_CREDENTIAL")
    return reply["data"]


def domain_integrity():
    program=r'''
import hashlib,json,sqlite3
db=sqlite3.connect('file:/state/phishkeen.sqlite3?mode=ro',uri=True)
result={}
for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='diagnostics' ORDER BY name"):
 h=hashlib.sha256();count=0
 for row in db.execute('SELECT * FROM "'+name+'" ORDER BY rowid'):
  h.update(json.dumps([x.hex() if isinstance(x,bytes) else x for x in row],separators=(',',':')).encode());count+=1
 result[name]={'rows':count,'sha256':h.hexdigest()}
print(json.dumps(result))
'''
    value=wsl("docker","--context","rootless","exec","-i",installation()["application"],"python","-B","-c",program)
    return json.loads(value)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    require(not args.report.exists(),"REPORT_EXISTS")
    original=installation();before=domain_integrity()
    restart()
    require(status()["state"]=="unissued","STARTUP_CODE_ISSUED")
    code=pairing_code()
    require(code==pairing_code(),"REPEATED_CLI_INVALIDATED_CODE")
    checks={"same_existing_installation":installation()["instance"]==original["instance"],
            "startup_has_no_code":True,"repeated_cli_reuses_valid_code":True}
    outcomes=[]
    started=time.monotonic()
    with sync_playwright() as p:
        browser=p.chromium.launch(channel="chrome",headless=False,chromium_sandbox=True)
        context=browser.new_context();page=context.new_page();page.goto(ORIGIN+"/pair")
        # No mocked clock, reduced production TTL, restart or code-regenerating
        # CLI call during this wait. Status queries are read-only.
        remaining=status()["expires_in_seconds"]
        deadline=time.monotonic()+remaining+2
        while time.monotonic()<deadline:
            print("Waiting for actual code expiry: "+str(max(0,int(deadline-time.monotonic())))+" seconds",flush=True)
            page.wait_for_timeout(min(45000,max(1,int((deadline-time.monotonic())*1000))))
        require(status()["state"]=="expired","REAL_EXPIRY_NOT_REACHED")
        page.reload()
        expired=submit(page,code);outcomes.append(expired)
        require(expired["status"]==401,"EXPIRED_CODE_ACCEPTED")
        feedback=page.locator("#feedback").inner_text()
        require("expired" in feedback and "pair-code" in feedback,"EXPIRY_RECOVERY_NOT_VISIBLE")
        checks.update(real_ten_minute_expiry=True,actionable_expired_code_message=True)
        fresh=pairing_code();require(fresh!=code and fresh==pairing_code(),"EXPIRED_CLI_CODE_NOT_REPLACED")
        another=context.new_page();another.goto(ORIGIN+"/pair");another.reload()
        paired=submit(page,fresh,enter=True);outcomes.append(paired)
        require(paired["status"]==200,"RENEWED_CODE_PAIRING_FAILED");dashboard(page,context)
        page.goto(ORIGIN+"/pair");require(page.url==ORIGIN+"/","AUTHENTICATED_PAIR_PAGE_NOT_REDIRECTED")
        checks.update(expired_code_cli_recovery_without_restart=True,multiple_tabs=True,first_dashboard=True,already_connected_redirect=True)
        page.screenshot(path=str(ROOT/(".runtime/"+args.report.stem+"-first.png")))
        second=browser.new_context();other=second.new_page();other.goto(ORIGIN+"/pair")
        used=submit(other,fresh);outcomes.append(used)
        require(used["status"]==401 and "already been used" in other.locator("#feedback").inner_text(),"CONSUMED_CODE_ACCEPTED_OR_UNEXPLAINED")
        next_code=pairing_code();require(next_code!=fresh,"CONSUMED_CODE_REISSUED")
        paired=submit(other,next_code);outcomes.append(paired)
        require(paired["status"]==200,"SECOND_BROWSER_FAILED");dashboard(other,second)
        require(page.evaluate("fetch('/session').then(r=>r.status)")==200,"OTHER_SESSION_REVOKED")
        checks.update(consumed_code_rejected=True,consumed_code_cli_recovery_without_restart=True,fresh_browser_dashboard=True,existing_session_preserved=True)
        unused=pairing_code()
        third=browser.new_context();last=third.new_page();last.goto(ORIGIN+"/pair")
        restart()
        require(status()["state"]=="unissued","RESTART_RETAINED_CODE")
        require(other.evaluate("fetch('/session').then(r=>r.status)")==401,"RESTART_RETAINED_SESSION")
        new=pairing_code();require(new!=unused,"RESTART_REUSED_CODE")
        stale=submit(last,new);outcomes.append(stale)
        require(stale["status"]==403 and "Reload" in last.locator("#feedback").inner_text(),"STALE_FORM_ACCEPTED_OR_UNEXPLAINED")
        last.reload();old=submit(last,unused);outcomes.append(old)
        require(old["status"]==401,"PRE_RESTART_CODE_ACCEPTED")
        paired=submit(last,new);outcomes.append(paired)
        require(paired["status"]==200,"POST_RESTART_PAIRING_FAILED");dashboard(last,third)
        last.screenshot(path=str(ROOT/(".runtime/"+args.report.stem+"-restart.png")))
        checks.update(restart_revokes_unused_code=True,restart_revokes_sessions=True,restart_revokes_bootstraps=True,post_restart_dashboard=True)
        after=domain_integrity()
        require(before==after,"INVESTIGATION_DATA_CHANGED")
        checks["all_investigation_tables_unchanged"]=True
        require(all(checks.values()),"ACCEPTANCE_CHECK_FAILED")
        output={"all_passed":True,"installation":installation()["instance"],"state_volume":installation()["volumes"]["state"],
                "image":installation()["image"],"browser":"Chrome "+browser.version,"headed":True,
                "seconds":round(time.monotonic()-started,3),"checks":checks,"browser_results":outcomes,
                "domain_integrity_before_and_after":before,"credentials_recorded":False,
                "driver_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        browser.close()
    with args.report.open("x",encoding="utf-8") as stream:json.dump(output,stream,indent=2);stream.write('\n')
    print(json.dumps({"all_passed":True,"checks":checks,"seconds":output["seconds"],"report":str(args.report)}),flush=True)


if __name__=="__main__":
    try:main()
    except Exception as error:
        # Browser exceptions may contain fill() values. Never print them.
        print(str(error) if type(error) is RuntimeError else type(error).__name__,flush=True)
        raise SystemExit(1) from None
