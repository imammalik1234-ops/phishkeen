import threading
from http_harness import AppHandler, BoundedHTTP
from ipc import IPC
from network_probe import inherited
import json

print(json.dumps({"inherited_at_startup": inherited()}), flush=True)
ipc = IPC("/ipc/worker.sock", "/state")
threading.Thread(target=ipc.serve, daemon=True).start()
print("ready", flush=True)
BoundedHTTP("/http/app.sock", AppHandler, unix=True).serve_forever()
