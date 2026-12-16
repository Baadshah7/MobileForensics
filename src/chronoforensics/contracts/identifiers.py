"""Deterministic SHA-256 identifier generation and canonical encoding.

Identifiers use explicit type-tagged canonical JSON encoding over UTF-8 with
prefix-based domain separation. No UUIDs, timestamps, randomness, or Python's
built-in ``hash()`` are used.

Canonicalization policies locked for WP4.1:
    - **Decimal:** Canonicalized from ``Decimal.as_tuple()`` (sign, digits,
      exponent) with trailing fractional/integral zeros stripped, making it
      completely independent of ambient ``decimal.getcontext()`` precision.
    - **Enum:** Encoded with module, qualified class name, and canonicalized
      underlying value so distinct Enum classes cannot collide.
    - **Negative zero (float):** ``-0.0`` and ``0.0`` normalize to ``0.0`` as
      equivalent canonical numeric zero identities.
    - **Datetime:** Timezone-aware datetimes preserve exact representation
      identity (``value.isoformat()``) rather than collapsing distinct offsets
      to UTC; naive datetimes are rejected.

Note:
    This canonical encoding is a WP4.1 foundational design and does not claim
    byte-for-byte compatibility with any unavailable original WP3 identifier
    specification.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from decimal import Decimal
from enum import Enum
import hashlib
import json
import math
from typing import Any

ALLOWED_IDENTIFIER_PREFIXES: frozenset[str] = frozenset(
    {
        "art_",
        "te_",
        "ev_",
        "bs_",
        "ca_",
        "inf_",
        "cnt_",
        "fnd_",
    }
)

_CANONICAL_SCHEME_VERSION = "chronoforensics-id-v1"


def _canonical_ast(value: Any) -> Any:
    """Convert a Python value into a collision-resistant, type-tagged AST.

    Every value is wrapped with an explicit type tag so distinct Python types
    (e.g., ``True`` vs ``1``, ``"1"`` vs ``1``, ``None`` vs ``"null"``,
    ``["ab", "c"]`` vs ``["a", "bc"]``) produce distinct canonical structures.
    """
    if value is None:
        return ["null"]

    # Check bool before int because bool is a subclass of int in Python.
    if isinstance(value, bool):
        return ["bool", value]

    if isinstance(value, Enum):
        enum_cls = type(value)
        return [
            "enum",
            enum_cls.__module__,
            enum_cls.__qualname__,
            _canonical_ast(value.value),
        ]

    if isinstance(value, int):
        return ["int", str(value)]

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float cannot be canonically encoded: {value!r}")
        normalized = 0.0 if value == 0.0 else value
        return ["float", repr(normalized)]

    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"Non-finite Decimal cannot be canonically encoded: {value!r}")
        sign, digits, exp = value.as_tuple()
        assert isinstance(exp, int)
        # Normalize zero (-0, 0.00, 0E+5) and strip trailing zeros independent of Decimal context.
        if not digits or all(d == 0 for d in digits):
            return ["decimal", 0, [], 0]
        digit_list = list(digits)
        while digit_list and digit_list[0] == 0:
            digit_list.pop(0)
        while digit_list and digit_list[-1] == 0:
            digit_list.pop()
            exp += 1
        return ["decimal", sign, digit_list, exp]

    if isinstance(value, str):
        return ["str", value]

    if isinstance(value, (bytes, bytearray)):
        return ["bytes", bytes(value).hex()]

    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Naive datetime cannot be canonically encoded; timezone required.")
        return ["datetime", value.isoformat()]

    if isinstance(value, (list, tuple)):
        return ["seq", [_canonical_ast(item) for item in value]]

    if isinstance(value, (set, frozenset)):
        encoded_items = [
            (canonical_encode_value(item), _canonical_ast(item)) for item in value
        ]
        encoded_items.sort(key=lambda pair: pair[0])
        return ["set", [ast for _, ast in encoded_items]]

    if isinstance(value, Mapping):
        encoded_entries = []
        for k, v in value.items():
            key_ast = _canonical_ast(k)
            key_bytes = json.dumps(
                key_ast, ensure_ascii=False, separators=(",", ":"), allow_nan=False
            )
            encoded_entries.append((key_bytes, [key_ast, _canonical_ast(v)]))
        encoded_entries.sort(key=lambda pair: pair[0])
        return ["map", [entry for _, entry in encoded_entries]]

    raise TypeError(f"Unsupported type for canonical identifier encoding: {type(value).__name__}")


def canonical_encode_value(value: Any) -> bytes:
    """Return deterministic UTF-8 canonical byte representation of ``value``."""
    ast = _canonical_ast(value)
    serialized = json.dumps(
        ast,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return serialized.encode("utf-8")


def make_identifier(prefix: str, payload: Mapping[str, Any]) -> str:
    """Generate a deterministic SHA-256 identifier with domain separation.

    Args:
        prefix: Entity prefix; must be in ``ALLOWED_IDENTIFIER_PREFIXES``.
        payload: Canonical mapping describing the entity identity.

    Returns:
        String formatted as ``<prefix><64-char lowercase hex sha256 digest>``.
    """
    if prefix not in ALLOWED_IDENTIFIER_PREFIXES:
        raise ValueError(
            f"Invalid identifier prefix {prefix!r}; expected one of {sorted(ALLOWED_IDENTIFIER_PREFIXES)}"
        )
    if not isinstance(payload, Mapping):
        raise TypeError(f"Identifier payload must be a mapping, got {type(payload).__name__}")

    envelope = {
        "scheme": _CANONICAL_SCHEME_VERSION,
        "domain_prefix": prefix,
        "payload": payload,
    }
    digest = hashlib.sha256(canonical_encode_value(envelope)).hexdigest()
    return f"{prefix}{digest}"


def validate_identifier(identifier: str, expected_prefix: str | None = None) -> str:
    """Validate that ``identifier`` matches the deterministic prefix+SHA-256 format."""
    if not isinstance(identifier, str):
        raise TypeError(f"Identifier must be a string, got {type(identifier).__name__}")

    if expected_prefix is not None:
        if expected_prefix not in ALLOWED_IDENTIFIER_PREFIXES:
            raise ValueError(f"Unknown expected_prefix {expected_prefix!r}")
        if not identifier.startswith(expected_prefix):
            raise ValueError(
                f"Identifier {identifier!r} must start with prefix {expected_prefix!r}"
            )
        hex_part = identifier[len(expected_prefix) :]
    else:
        matching = [p for p in ALLOWED_IDENTIFIER_PREFIXES if identifier.startswith(p)]
        if not matching:
            raise ValueError(f"Identifier {identifier!r} does not have an allowed prefix")
        hex_part = identifier[len(matching[0]) :]

    if len(hex_part) != 64 or any(ch not in "0123456789abcdef" for ch in hex_part):
        raise ValueError(
            f"Identifier {identifier!r} must end with 64 lowercase hexadecimal characters"
        )
    return identifier


def artifact_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic Artifact identifier (``art_``)."""
    return make_identifier("art_", payload)


def timeline_entry_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic TimelineEntry identifier (``te_``)."""
    return make_identifier("te_", payload)


def event_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic Event identifier (``ev_``)."""
    return make_identifier("ev_", payload)


def boot_session_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic BootSession identifier (``bs_``)."""
    return make_identifier("bs_", payload)


def clock_anchor_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic ClockAnchor identifier (``ca_``)."""
    return make_identifier("ca_", payload)


def inferred_event_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic InferredEvent identifier (``inf_``)."""
    return make_identifier("inf_", payload)


def contradiction_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic Contradiction identifier (``cnt_``)."""
    return make_identifier("cnt_", payload)


def finding_id(payload: Mapping[str, Any]) -> str:
    """Generate a deterministic ForensicFinding identifier (``fnd_``)."""
    return make_identifier("fnd_", payload)


__all__ = [
    "ALLOWED_IDENTIFIER_PREFIXES",
    "artifact_id",
    "boot_session_id",
    "canonical_encode_value",
    "clock_anchor_id",
    "contradiction_id",
    "event_id",
    "finding_id",
    "inferred_event_id",
    "make_identifier",
    "timeline_entry_id",
    "validate_identifier",
]
