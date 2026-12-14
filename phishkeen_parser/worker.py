"""Disposable offline parser process; original bytes arrive only on stdin."""
import hashlib
import math
import struct
import sys

from phishkeen_contracts.validation import load_json
from .contracts import encode_bundle, validate_inventory
from .parser import parse_email, ParserStopped
from .policy import ParserPolicy
from .version import parser_identity


def apply_process_limits(policy):
    import resource
    # Address space is a measurable backstop, not an RSS/cgroup memory claim.
    for name, maximum in ((resource.RLIMIT_AS, policy.memory_bytes),
                          (resource.RLIMIT_CPU, max(1, math.ceil(policy.analysis_ms / 1000) + 1)),
                          (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0),
                          (resource.RLIMIT_NOFILE, 32)):
        _, hard = resource.getrlimit(name)
        effective = maximum if hard == resource.RLIM_INFINITY else min(maximum, hard)
        resource.setrlimit(name, (effective, effective))


def failed_inventory(policy, request, reason):
    return {"descriptor_version": "1.0.0", "kind": "parsed_message",
            "parser": parser_identity(),
            "input_sha256": request["input_sha256"], "input_bytes": request["input_bytes"],
            "policy_sha256": policy.sha256, "root_part_id": None, "part_ids": [],
            "complete": False, "truncated": False, "outcome": "failed", "limits": [], "reasons": [reason]}, []


def main():
    # Trusted application configuration, separately bounded from source email.
    prefix = sys.stdin.buffer.read(4)
    if len(prefix) != 4:
        return 2
    length = struct.unpack("!I", prefix)[0]
    if not 1 <= length <= 4096:
        return 2
    request = load_json(sys.stdin.buffer.read(length), maximum=4096)
    if set(request) != {"policy", "input_bytes", "input_sha256"}:
        return 2
    policy = ParserPolicy(**request["policy"])
    if type(request["input_bytes"]) is not int or not 1 <= request["input_bytes"] <= policy.raw_input_bytes:
        return 2
    apply_process_limits(policy)
    try:
        raw = sys.stdin.buffer.read(policy.raw_input_bytes + 1)
        if len(raw) != request["input_bytes"] or hashlib.sha256(raw).hexdigest() != request["input_sha256"]:
            return 2
        message, parts = parse_email(raw, policy)
        validate_inventory(message, parts, policy, input_sha256=request["input_sha256"], input_bytes=len(raw))
        output = encode_bundle(message, parts)
        if len(output) > policy.transport_bytes:
            raise ValueError("output bound")
    except MemoryError:
        message, parts = failed_inventory(policy, request, "parser_memory_limit")
        output = encode_bundle(message, parts)
    except ParserStopped:
        message, parts = failed_inventory(policy, request, "parser_timeout")
        output = encode_bundle(message, parts)
    except Exception:
        # No raw exception text, header/body, path, or stack trace crosses this boundary.
        message, parts = failed_inventory(policy, request, "parser_exception")
        output = encode_bundle(message, parts)
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
