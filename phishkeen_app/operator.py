"""Private app-UID Unix operator channel; never reachable through browser ingress."""
import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import stat
import struct


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError()
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    if type(value) is not dict: raise ValueError()
    return value


class Operator:
    def __init__(self, path, sessions, epoch, image):
        self.path, self.sessions, self.epoch, self.image = Path(path), sessions, epoch, image
        self.active = 0
        self.tasks = set()

    async def start(self):
        if self.path.exists() or self.path.is_symlink():
            info = self.path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid(): raise ValueError("OPERATOR_ENDPOINT")
            self.path.unlink()
        self.server = await asyncio.start_unix_server(self.handle, path=self.path, limit=256)
        self.path.chmod(0o600)

    async def close(self):
        self.server.close()
        await self.server.wait_closed()
        if self.tasks: await asyncio.gather(*list(self.tasks), return_exceptions=True)
        self.path.unlink(missing_ok=True)

    async def handle(self, reader, writer):
        if self.active >= 4:
            writer.close()
            return
        task = asyncio.current_task()
        self.tasks.add(task)
        self.active += 1
        try:
            async with asyncio.timeout(2):
                peer = struct.unpack("3i", writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if peer[1] != os.getuid(): raise ValueError()
                size = struct.unpack("!I", await reader.readexactly(4))[0]
                if not 1 <= size <= 128: raise ValueError()
                request = decode(await reader.readexactly(size))
                if set(request) != {"version","operation"} or type(request["version"]) is not int or request["version"] != 1:
                    raise ValueError()
                if request["operation"] not in {"code","status"}: raise ValueError()
                try:
                    data = self.sessions.issue_code() if request["operation"] == "code" else self.sessions.pairing_status()
                    if request["operation"] == "code":
                        data["expires_at"] = (datetime.now(timezone.utc) + timedelta(seconds=data["expires_in_seconds"])).isoformat().replace("+00:00","Z")
                    reply = {"ok":True,"version":1,"epoch":self.epoch,"image":self.image,"data":data}
                except Exception as error:
                    reason = getattr(error,"reason",None)
                    if reason not in {"RATE_LIMITED","SESSION_CAPACITY"}: raise
                    reply = {"ok":False,"version":1,"reason":reason}
                raw = json.dumps(reply, separators=(",",":")).encode()
                if len(raw) > 2048: raise ValueError()
                writer.write(struct.pack("!I",len(raw))+raw)
                await writer.drain()
        except Exception:
            pass  # No exception/request/response content may enter logs.
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            finally:
                self.active -= 1
                self.tasks.discard(task)


def request(path, operation):
    def receive(sock, size):
        result = bytearray()
        while len(result) < size:
            chunk = sock.recv(size-len(result))
            if not chunk: raise ValueError()
            result.extend(chunk)
        return bytes(result)
    raw = json.dumps({"version":1,"operation":operation}).encode()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        sock.sendall(struct.pack("!I",len(raw))+raw)
        size = struct.unpack("!I",receive(sock,4))[0]
        if not 1 <= size <= 2048: raise ValueError()
        return decode(receive(sock,size))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["code","status"])
    args = parser.parse_args()
    # Fixed private path. Never expose an HTTP endpoint or arbitrary operation.
    print(json.dumps(request("/state/pairing.sock", args.operation)))


if __name__ == "__main__":
    try: main()
    except Exception:
        raise SystemExit("PAIRING_OPERATOR_UNAVAILABLE") from None
