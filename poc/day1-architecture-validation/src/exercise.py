"""Container-side IPC/permission exercises. Synthetic data only."""
import errno
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path
from ipc import connect
from protocol import OwnedEndpoint, receive, send


def transaction(job, seq=1, generation=None):
    sock, current = connect()
    with sock:
        send(sock, {"generation": generation or current, "job": job, "seq": seq})
        stages = [receive(sock)["stage"], receive(sock)["stage"]]
        if stages[-1] == "accepted":
            stages.append(receive(sock)["stage"])
    return stages


def forbidden(action):
    try:
        action()
    except OSError as error:
        assert error.errno in (errno.EACCES, errno.EROFS, errno.EPERM), error
        return error.errno
    raise AssertionError("unexpected permission")


mode = sys.argv[1]
out = {}
if mode == "permissions":
    metadata = os.stat("/ipc/worker.sock")
    out["socket"] = {"uid": metadata.st_uid, "gid": metadata.st_gid, "mode": oct(metadata.st_mode & 0o777)}
    assert out["socket"] == {"uid": 10001, "gid": 20002, "mode": "0o660"}, out
    directory = os.stat("/ipc")
    assert directory.st_uid == 10001 and directory.st_gid == 20002 and directory.st_mode & 0o777 == 0o750
    sock, _ = connect(); sock.close()
    out["create"] = forbidden(lambda: Path("/ipc/forbidden").write_text("synthetic"))
    out["unlink"] = forbidden(lambda: os.unlink("/ipc/worker.sock"))
    out["replace"] = forbidden(lambda: os.rename("/ipc/worker.sock", "/ipc/replaced.sock"))
elif mode == "unauthorized":
    out["connect"] = forbidden(lambda: connect())
elif mode == "ingress-boundary":
    assert not Path("/ipc").exists()
    assert not Path("/state").exists()
    assert not Path("/var/run/docker.sock").exists()
    assert not Path("/run/user/1000/docker.sock").exists()
    sock = socket.socket(socket.AF_UNIX)
    sock.connect("/http/app.sock"); sock.close()
    metadata = os.stat("/http/app.sock")
    out["socket"] = {"uid": metadata.st_uid, "gid": metadata.st_gid, "mode": oct(metadata.st_mode & 0o777)}
    assert out["socket"] == {"uid": 10001, "gid": 20001, "mode": "0o660"}, out
    directory = os.stat("/http")
    assert directory.st_uid == 10001 and directory.st_gid == 20001 and directory.st_mode & 0o777 == 0o750
    out["create"] = forbidden(lambda: Path("/http/forbidden").write_text("synthetic"))
    out["unlink"] = forbidden(lambda: os.unlink("/http/app.sock"))
    out["only_http_mount"] = True
elif mode == "duplicate-owner":
    try:
        OwnedEndpoint("/ipc/worker.sock", 20002)
    except BlockingIOError:
        out["exclusive_owner"] = True
    else:
        raise AssertionError("duplicate owner")
elif mode == "frames":
    job = "j" + str(time.time_ns())
    start = time.monotonic()
    assert transaction(job) == ["received", "accepted", "committed"]
    out["commit_delay"] = time.monotonic() - start
    assert out["commit_delay"] >= 0.28
    assert transaction(job) == ["received", "duplicate"]
    assert transaction("seq", seq=2) == ["received", "rejected"]
    assert transaction("stale", generation="old") == ["received", "rejected"]
    for name, payload in (("truncated", b"\x00\x00"),
                           ("oversized", struct.pack("!I", 4097)),
                           ("badjson", struct.pack("!I", 1) + b"{")):
        sock, _ = connect()
        with sock:
            sock.sendall(payload); sock.shutdown(socket.SHUT_WR)
            assert sock.recv(1) == b"", name
        out[name] = "closed"
    sock, _ = connect()
    start = time.monotonic()
    with sock:
        assert sock.recv(1) == b""
    out["stall_closed_seconds"] = time.monotonic() - start
    assert out["stall_closed_seconds"] < 1.3
    # Lost final acknowledgement: retry cannot create another marker.
    sock, generation = connect()
    lost = "lost" + str(time.time_ns())
    send(sock, {"generation": generation, "job": lost, "seq": 1})
    assert receive(sock)["stage"] == "received"
    assert receive(sock)["stage"] == "accepted"
    sock.close()
    time.sleep(0.4)
    assert transaction(lost) == ["received", "duplicate"]
    out["lost_ack_duplicate"] = True
elif mode == "stale":
    assert transaction("staleafterrestart", generation=sys.argv[2]) == ["received", "rejected"]
    assert transaction("fresh" + str(time.time_ns())) == ["received", "accepted", "committed"]
    out["stale_rejected_fresh_committed"] = True
elif mode == "generation":
    sock, generation = connect(); sock.close()
    out["generation"] = generation
elif mode == "pending":
    sock, generation = connect()
    send(sock, {"generation": generation, "job": "interrupted", "seq": 1})
    assert receive(sock)["stage"] == "received"
    assert receive(sock)["stage"] == "accepted"
    # Application killed by the host before the POC's 0.3-second commit window.
    print("accepted", flush=True)
    try:
        terminal = receive(sock)
    except (EOFError, OSError):
        out["incomplete_not_successful"] = True
    else:
        raise AssertionError(terminal)
    sock.close()
else:
    raise ValueError(mode)
print(json.dumps(out))
