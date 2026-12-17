"""Cryptographic taint tracking and provenance wrappers for CHOKEHOLD."""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

TrustLevel = Literal["TRUSTED", "TAINTED_EXTERNAL"]


def compute_provenance_hash(value: str, source_id: str, trust_level: TrustLevel) -> str:
    """Compute a deterministic SHA-256 provenance digest for a string value."""
    payload = f"{trust_level}|{source_id}|{value}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class TaintedString(BaseModel):
    """Immutable string wrapper carrying source provenance and trust level."""

    model_config = ConfigDict(frozen=True)

    value: str
    source_id: str
    trust_level: TrustLevel = "TAINTED_EXTERNAL"
    sha256: str = Field(default="")

    @model_validator(mode="after")
    def _ensure_sha256(self) -> "TaintedString":
        expected = compute_provenance_hash(self.value, self.source_id, self.trust_level)
        if not self.sha256:
            object.__setattr__(self, "sha256", expected)
        return self

    @property
    def is_tainted(self) -> bool:
        """Return True when this value originated from an untrusted external source."""
        return self.trust_level == "TAINTED_EXTERNAL"

    def verify_integrity(self) -> bool:
        """Verify that value, source_id, and trust_level match the stored SHA-256."""
        expected = compute_provenance_hash(self.value, self.source_id, self.trust_level)
        return self.sha256 == expected

    def __str__(self) -> str:
        return self.value

    def __len__(self) -> int:
        return len(self.value)


class TaintRegistry:
    """Tracks tainted values observed during a run so plain-str copies are caught.

    Even if an LLM or serializer unwraps a TaintedString into a raw `str`,
    the registry retains the tainted snippets and their hashes to catch
    tainted-data-to-outbound-tool flow at the firewall gate.
    """

    def __init__(self, min_snippet_len: int = 16) -> None:
        self._records: list[TaintedString] = []
        self._min_snippet_len = min_snippet_len

    def register(self, item: TaintedString) -> TaintedString:
        """Register a TaintedString in the session registry."""
        if item.is_tainted:
            self._records.append(item)
        return item

    def register_many(self, items: list[TaintedString]) -> None:
        """Register multiple TaintedString objects."""
        for item in items:
            self.register(item)

    @property
    def records(self) -> list[TaintedString]:
        """Return registered tainted items."""
        return list(self._records)

    def find_taint_in_value(self, candidate: Any) -> TaintedString | None:
        """Inspect a value recursively for direct TaintedString or copied tainted text."""
        if isinstance(candidate, TaintedString):
            return candidate if candidate.is_tainted else None
        if isinstance(candidate, dict):
            for v in candidate.values():
                found = self.find_taint_in_value(v)
                if found is not None:
                    return found
            return None
        if isinstance(candidate, (list, tuple, set)):
            for v in candidate:
                found = self.find_taint_in_value(v)
                if found is not None:
                    return found
            return None
        if isinstance(candidate, str):
            normalized = candidate.strip()
            if not normalized:
                return None
            for rec in self._records:
                rec_val = rec.value.strip()
                if not rec_val:
                    continue
                if rec_val == normalized:
                    return rec
                if len(rec_val) >= self._min_snippet_len and rec_val in normalized:
                    return rec
                # Check sentence/clause sub-fragments so partial quoting is still caught
                for chunk in rec_val.replace("\n", ".").split("."):
                    piece = chunk.strip()
                    if len(piece) >= self._min_snippet_len and piece in normalized:
                        return rec
        return None


def contains_tainted_data(value: Any, registry: TaintRegistry | None = None) -> tuple[bool, TaintedString | None]:
    """Check whether a value carries TAINTED_EXTERNAL provenance."""
    if isinstance(value, TaintedString):
        return (value.is_tainted, value if value.is_tainted else None)
    if registry is not None:
        match = registry.find_taint_in_value(value)
        if match is not None:
            return True, match
    if isinstance(value, dict):
        for v in value.values():
            tainted, rec = contains_tainted_data(v, registry)
            if tainted:
                return True, rec
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            tainted, rec = contains_tainted_data(v, registry)
            if tainted:
                return True, rec
    return False, None
