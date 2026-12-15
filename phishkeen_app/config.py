from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import secrets

from phishkeen_contracts.validation import digest, identifier, require, validate_manifest
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.version import ANALYZER
from phishkeen_analysis import ANALYZERS
from phishkeen_analysis.qr import PIXELS

PROFILE = "static-threat-v1"
POLICY = ParserPolicy(analysis_ms=15000)


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Config:
    state: Path
    image: str
    http_socket: str = "/http/app.sock"
    worker_socket: str = "/ipc/worker.sock"
    control_socket: str = "/control/controller.sock"
    control_key: Path = Path("/credentials/control.key")
    host: str = "127.0.0.1:18766"
    upload_ms: int = 120000
    upload_idle_ms: int = 10000
    queue_size: int = 1

    def __post_init__(self):
        require(self.state.is_absolute() and bool(re.fullmatch(r"sha256:[a-f0-9]{64}", self.image)), "INVALID_REQUEST")
        require(self.host == "127.0.0.1:18766" and type(self.queue_size) is int and self.queue_size == 1, "INVALID_REQUEST")
        require(type(self.upload_ms) is int and type(self.upload_idle_ms) is int
                and 0 < self.upload_idle_ms <= self.upload_ms <= 120000, "INVALID_REQUEST")
        require(all(Path(p).is_absolute() and len(os_path.encode()) <= 100
                    for p in (self.http_socket, self.worker_socket, self.control_socket) for os_path in (str(p),)), "INVALID_REQUEST")

    @property
    def origin(self):
        return "http://" + self.host


def manifest(image):
    value = {"schema_version": "1.0.0", "application_version": "0.3.0", "api_version": "1.0.0",
             "worker_protocol_version": "1.0.0", "worker_image_digest": image,
             "parser": dict(ANALYZER), "analyzers": [dict(ANALYZER), *ANALYZERS.values()], "ruleset_version": "1.0.0",
             "configuration_sha256": digest({"parser": POLICY.to_dict(), "static_version": "1.0.0",
                 "body_bytes": 65536, "static_bytes": 196608, "static_nodes": 96, "findings": 64, "image_pixels": PIXELS}),
             "profile_id": PROFILE, "profile_version": "1.0.0",
             "mime_features": ["mixed", "alternative", "header_inventory", "embedded_message"], "image_codecs": ["png", "jpeg"],
             "qualified_profiles": [], "capabilities": [{"id": "mime_inventory", "operation": "inspect",
                 "status": "not_qualified", "reason": "release_qualification_pending", "analyzer": dict(ANALYZER),
                 "qualification_id": None}] + [{"id": name + "_static", "operation": "inspect",
                 "status": "not_qualified", "reason": "release_qualification_pending", "analyzer": analyzer,
                 "qualification_id": None} for name, analyzer in ANALYZERS.items()],
             "resource_limits": {"raw_input_bytes": POLICY.raw_input_bytes, "derived_bytes": POLICY.retained_bytes,
                 "object_count": min(256, POLICY.mime_parts + 97), "mime_depth": POLICY.mime_depth, "mime_parts": POLICY.mime_parts,
                 "image_pixels": PIXELS, "analysis_ms": POLICY.analysis_ms, "memory_bytes": 536870912,
                 "pids": 32, "cpu_millicores": 500, "disk_io_throttling": "unavailable"}}
    validate_manifest(value)
    return value
