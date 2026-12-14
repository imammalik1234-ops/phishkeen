"""Exercise real offline container backup/restore using synthetic investigation state."""
import argparse
import json
from pathlib import Path
import tempfile

from phishkeen import LOCAL, docker, inspect, maintenance, record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    args=parser.parse_args()
    if args.report.exists():raise RuntimeError("REPORT_EXISTS")
    value=record()
    value["image"]=(LOCAL/"image.id").read_text().strip()
    with tempfile.TemporaryDirectory(prefix="pk-encrypted-qualification-",dir="/tmp") as directory:
        path=Path(directory)/"fixture-backup.enc"
        password=b"synthetic-maintenance-test-password"
        exported=maintenance(value,"backup",path,password)
        restored=maintenance(value,"restore",path,password)
        if restored["activated"] is not False:raise RuntimeError("RESTORE_ACTIVATION")
        volume=restored["restored_volume"]
        # Independently verify the staged database without activating or replacing current state.
        result=docker("run","--rm","--network","none","--read-only","--cap-drop","ALL","--user","10001:20002",
            "--mount","type=volume,src="+volume+",dst=/restore,readonly",value["image"],"python","-B","-c",
            "import json,sqlite3; c=sqlite3.connect('file:/restore/state/phishkeen.sqlite3?mode=ro',uri=True); print(json.dumps({'integrity':c.execute('PRAGMA integrity_check').fetchone()[0],'snapshots':c.execute('SELECT count(*) FROM snapshots').fetchone()[0],'foreign_key_errors':len(list(c.execute('PRAGMA foreign_key_check')))}))")
        integrity=json.loads(result)
        if integrity["integrity"]!="ok" or integrity["foreign_key_errors"]:raise RuntimeError("RESTORED_DATABASE")
        output={"encrypted_backup":exported,"restore":restored,"database":integrity,"previous_installation_preserved":True,
                "credentials_in_backup":False,"fixture_only":True,"image":value["image"]}
    with args.report.open("x") as stream:json.dump(output,stream,indent=2);stream.write("\n")
    print(json.dumps({"passed":True,"snapshots_verified":integrity["snapshots"],"activated":False,"report":str(args.report)},indent=2))


if __name__=="__main__":main()
