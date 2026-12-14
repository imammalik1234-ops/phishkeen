"""Local syscall probes only: never connect to an external destination."""
import ctypes
import errno
import json
import os
import socket
import subprocess
import sys


def inherited():
    result = []
    for value in os.listdir("/proc/self/fd"):
        try:
            if os.readlink("/proc/self/fd/" + value).startswith("socket:"):
                with socket.fromfd(int(value), socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    domain = sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN)
                    result.append({"fd": int(value), "domain": domain})
        except OSError:
            continue
    return result


def probe(strict=True):
    result = {"inherited": inherited(), "creation": {}, "pairs": {}}
    for name, family, kind in (("ipv4_tcp", socket.AF_INET, socket.SOCK_STREAM),
                                ("ipv4_udp", socket.AF_INET, socket.SOCK_DGRAM),
                                ("ipv6_tcp", socket.AF_INET6, socket.SOCK_STREAM),
                                ("ipv6_udp", socket.AF_INET6, socket.SOCK_DGRAM),
                                ("raw", socket.AF_INET, socket.SOCK_RAW),
                                ("packet", socket.AF_PACKET, socket.SOCK_RAW)):
        try:
            with socket.socket(family, kind):
                result["creation"][name] = "created"
        except OSError as error:
            result["creation"][name] = error.errno
    libc = ctypes.CDLL(None, use_errno=True)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_PACKET):
        fds = (ctypes.c_int * 2)()
        rc = libc.socketpair(family, socket.SOCK_STREAM, 0, fds)
        result["pairs"][str(int(family))] = ctypes.get_errno() if rc < 0 else "created"
        if rc == 0:
            os.close(fds[0]); os.close(fds[1])
    with _unix_pair() as pair:
        pair[0].sendall(b"unix")
        result["unix"] = pair[1].recv(4).decode()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            sock.connect(("127.0.0.1", 9))
        result["loopback"] = "connected"
    except OSError as error:
        result["loopback"] = error.errno
    if strict:
        try:
            socket.getaddrinfo("synthetic.invalid", 80)
            result["dns"] = "resolved"
        except OSError as error:
            result["dns"] = {"errno": error.errno, "type": type(error).__name__}
        assert all(value == errno.EPERM for value in result["creation"].values()), result
        assert all(value == errno.EPERM for value in result["pairs"].values()), result
        assert result["loopback"] == errno.EPERM, result
        assert result["dns"] != "resolved", result
    assert not any(fd["domain"] in (socket.AF_INET, socket.AF_INET6, socket.AF_PACKET)
                   for fd in result["inherited"]), result
    return result


class _unix_pair:
    def __enter__(self):
        self.pair = socket.socketpair(socket.AF_UNIX)
        return self.pair
    def __exit__(self, *_):
        for sock in self.pair:
            sock.close()


if __name__ == "__main__":
    strict = "--baseline" not in sys.argv
    result = {"parent": probe(strict)}
    if "--child" not in sys.argv:
        child = subprocess.run([sys.executable, __file__, "--child"] + ([] if strict else ["--baseline"]),
                               capture_output=True, text=True, timeout=5, check=True)
        result["analyzer_child"] = json.loads(child.stdout)
    print(json.dumps(result))
