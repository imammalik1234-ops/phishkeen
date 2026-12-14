"""A real separate process waits at a selected durability boundary to be killed."""
import sys
import time
from pathlib import Path

from phishkeen_app.storage import Store
from storage_support import prepare

store = Store(Path(sys.argv[1]))
inv, report = prepare(store)


def barrier(phase):
    if phase == sys.argv[2]:
        print(inv["current_run_id"], flush=True)
        while True:
            time.sleep(1)


store.commit_report(inv["current_run_id"], report, hook=barrier)
raise RuntimeError("Expected crash boundary was not reached")
