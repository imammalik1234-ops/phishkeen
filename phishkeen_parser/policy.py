"""Explicitly selected offline profile; not a qualified production deployment."""
from dataclasses import asdict, dataclass

from phishkeen_contracts.validation import digest


@dataclass(frozen=True)
class ParserPolicy:
    descriptor_version: str = "1.0.0"
    raw_input_bytes: int = 4 * 1024 * 1024
    mime_depth: int = 12
    mime_parts: int = 128
    header_bytes: int = 16384
    header_count: int = 64
    header_value_bytes: int = 2048
    metadata_bytes: int = 262144
    retained_bytes: int = 524288
    analysis_ms: int = 5000
    memory_bytes: int = 268435456

    def __post_init__(self):
        if self.descriptor_version != "1.0.0":
            raise ValueError("DESCRIPTOR_VERSION")
        maxima = {"raw_input_bytes": 104857600, "mime_depth": 20, "mime_parts": 254,
                  "header_bytes": 65536, "header_count": 128, "header_value_bytes": 4096,
                  "metadata_bytes": 1048576, "retained_bytes": 2097152,
                  "analysis_ms": 3600000, "memory_bytes": 8589934592}
        for name, maximum in maxima.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("INVALID_PARSER_POLICY")
        if (self.metadata_bytes < 4096 or self.retained_bytes < self.metadata_bytes + 8192
                or self.memory_bytes < 67108864 or self.raw_input_bytes + self.retained_bytes > 104857600):
            raise ValueError("INVALID_PARSER_POLICY")

    def to_dict(self):
        return asdict(self)

    @property
    def sha256(self):
        return digest(self.to_dict())

    @property
    def transport_bytes(self):
        return 4096 + (self.mime_parts + 1) * 256 + (self.retained_bytes * 4 + 2) // 3
