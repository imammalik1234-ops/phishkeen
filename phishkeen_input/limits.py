"""Explicit local configuration, not a new wire contract or approved profile."""

from dataclasses import dataclass

from phishkeen_contracts.validation import BUNDLE


class InputRejected(ValueError):
    """Safe Day 2 public error category; does not contain source/OS diagnostics."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class InputLimits:
    # No defaults: deployment policy must supply every value explicitly.
    maximum_bytes: int
    chunk_bytes: int
    idle_ms: int
    duration_ms: int
    concurrent_objects: int
    staging_bytes: int

    def __post_init__(self):
        for value in vars(self).values():
            if type(value) is not int or value <= 0:
                raise ValueError("INVALID_INPUT_LIMITS")
        ceiling = BUNDLE["$defs"]["ObjectManifest"]["properties"]["byte_length"]["maximum"]
        if (
            self.maximum_bytes > ceiling
            or self.chunk_bytes > 262144
            or self.staging_bytes < self.maximum_bytes
            or self.idle_ms > self.duration_ms
            or self.duration_ms > 3600000
            or self.concurrent_objects > 1024
            or self.staging_bytes > 2**53 - 1
        ):
            raise ValueError("INVALID_INPUT_LIMITS")
