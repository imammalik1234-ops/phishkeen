from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets

from phishkeen_contracts.validation import digest, identifier, validate_manifest
from phishkeen_parser.policy import ParserPolicy
from phishkeen_parser.version import ANALYZER

PROFILE = "static-mime-v1"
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

    @property
    def origin(self):
        return "http://" + self.host


def manifest(image):
    value = {"schema_version": "1.0.0", "application_version": "0.2.0", "api_version": "1.0.0",
             "worker_protocol_version": "1.0.0", "worker_image_digest": image,
             "parser": dict(ANALYZER), "analyzers": [dict(ANALYZER)], "ruleset_version": "1.0.0",
             "configuration_sha256": digest(POLICY.to_dict()), "profile_id": PROFILE, "profile_version": "1.0.0",
             "mime_features": ["mixed", "alternative", "header_inventory", "embedded_message"], "image_codecs": [],
             "qualified_profiles": [], "capabilities": [{"id": "mime_inventory", "operation": "inspect",
                 "status": "not_qualified", "reason": "release_qualification_pending", "analyzer": dict(ANALYZER),
                 "qualification_id": None}],
             "resource_limits": {"raw_input_bytes": POLICY.raw_input_bytes, "derived_bytes": POLICY.retained_bytes,
                 "object_count": POLICY.mime_parts + 1, "mime_depth": POLICY.mime_depth, "mime_parts": POLICY.mime_parts,
                 "image_pixels": 1, "analysis_ms": POLICY.analysis_ms, "memory_bytes": 536870912,
                 "pids": 32, "cpu_millicores": 500, "disk_io_throttling": "unavailable"}}
    validate_manifest(value)
    return value
