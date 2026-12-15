"""Select only the fixed static-analysis child under the existing process harness."""
import struct
import sys

from phishkeen_contracts.validation import canonical
from phishkeen_parser.supervisor import _run_command


def run_analysis(admitted, policy, *, parent, cancelled=lambda: False):
    manifest = admitted.manifest
    request = canonical({"policy": policy.to_dict(), "input_bytes": manifest["byte_length"], "input_sha256": manifest["sha256"]})

    def chunks():
        yield struct.pack("!I", len(request)) + request
        for offset in range(0, manifest["byte_length"], 65536):
            yield admitted.read_at(offset, 65536)

    return _run_command([sys.executable, "-B", "-m", "phishkeen_analysis.worker"], chunks(),
        maximum_output=policy.transport_bytes, duration_ms=policy.analysis_ms, parent=parent, cancelled=cancelled)
