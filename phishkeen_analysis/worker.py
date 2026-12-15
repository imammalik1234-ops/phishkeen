"""Finite offline analysis child; no broker credentials or inherited channels."""
import hashlib
import struct
import sys

from phishkeen_contracts.validation import load_json, require
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.worker import apply_process_limits
from .pipeline import Pipeline
from .transport import encode


def main():
    prefix = sys.stdin.buffer.read(4)
    require(len(prefix) == 4, "ANALYSIS_REQUEST")
    size = struct.unpack("!I", prefix)[0]
    require(1 <= size <= 4096, "ANALYSIS_REQUEST")
    request = load_json(sys.stdin.buffer.read(size), maximum=4096)
    require(set(request) == {"policy", "input_bytes", "input_sha256"}, "ANALYSIS_REQUEST")
    policy = ParserPolicy(**request["policy"])
    require(type(request["input_bytes"]) is int and 1 <= request["input_bytes"] <= policy.raw_input_bytes, "INPUT_LIMIT")
    apply_process_limits(policy)
    raw = sys.stdin.buffer.read(policy.raw_input_bytes + 1)
    require(len(raw) == request["input_bytes"] and hashlib.sha256(raw).hexdigest() == request["input_sha256"], "INPUT_INTEGRITY")
    output = encode(Pipeline(raw, policy).run())
    require(len(output) <= policy.transport_bytes, "PARSER_OUTPUT_LIMIT")
    sys.stdout.buffer.write(output)
    sys.stdout.buffer.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never disclose input, paths, tokens or native exception payloads.
        raise SystemExit(2) from None
