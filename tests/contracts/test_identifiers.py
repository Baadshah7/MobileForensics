"""Tests for deterministic SHA-256 identifiers and canonical encoding."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from enum import Enum
import pytest

from chronoforensics.contracts.enums import StorageOrigin
from chronoforensics.contracts.identifiers import (
    ALLOWED_IDENTIFIER_PREFIXES,
    artifact_id,
    boot_session_id,
    clock_anchor_id,
    contradiction_id,
    event_id,
    finding_id,
    inferred_event_id,
    make_identifier,
    timeline_entry_id,
    validate_identifier,
)


def test_all_required_prefixes_and_determinism() -> None:
    payload = {"source": "mmssms.db", "row": 42}
    builders = {
        "art_": artifact_id,
        "te_": timeline_entry_id,
        "ev_": event_id,
        "bs_": boot_session_id,
        "ca_": clock_anchor_id,
        "inf_": inferred_event_id,
        "cnt_": contradiction_id,
        "fnd_": finding_id,
    }
    assert set(builders.keys()) == ALLOWED_IDENTIFIER_PREFIXES

    generated = set()
    for prefix, builder in builders.items():
        first = builder(payload)
        second = builder(payload)
        assert first == second
        assert first.startswith(prefix)
        assert len(first) == len(prefix) + 64
        validate_identifier(first, expected_prefix=prefix)
        generated.add(first)

    # Domain separation: same payload across 8 entity types produces 8 distinct IDs.
    assert len(generated) == 8


def test_unicode_and_null_distinctions() -> None:
    id_unicode_1 = artifact_id({"name": "café_📱_αβγ"})
    id_unicode_2 = artifact_id({"name": "café_📱_αβγ"})
    id_ascii = artifact_id({"name": "cafe_phone_abg"})
    assert id_unicode_1 == id_unicode_2
    assert id_unicode_1 != id_ascii

    id_null = event_id({"value": None})
    id_str_null = event_id({"value": "null"})
    id_str_none = event_id({"value": "None"})
    assert len({id_null, id_str_null, id_str_none}) == 3


def test_integer_boolean_and_string_type_separation() -> None:
    id_int_1 = event_id({"flag": 1})
    id_bool_true = event_id({"flag": True})
    id_str_1 = event_id({"flag": "1"})
    id_int_0 = event_id({"flag": 0})
    id_bool_false = event_id({"flag": False})
    assert len({id_int_1, id_bool_true, id_str_1, id_int_0, id_bool_false}) == 5


def test_mapping_order_independence_and_nested_structures() -> None:
    a = finding_id(
        {
            "b": {"z": 1, "a": [1, 2, {"y": True, "x": None}]},
            "a": "value",
            10: "int-key",
        }
    )
    b = finding_id(
        {
            10: "int-key",
            "a": "value",
            "b": {"a": [1, 2, {"x": None, "y": True}], "z": 1},
        }
    )
    assert a == b


def test_set_order_independence_and_list_order_preservation() -> None:
    set_a = contradiction_id({"origins": {StorageOrigin.SQLITE_MAIN, StorageOrigin.SQLITE_SHM}})
    set_b = contradiction_id({"origins": frozenset({StorageOrigin.SQLITE_SHM, StorageOrigin.SQLITE_MAIN})})
    assert set_a == set_b

    list_a = timeline_entry_id({"steps": ["first", "second"]})
    list_b = timeline_entry_id({"steps": ["second", "first"]})
    assert list_a != list_b


def test_ambiguous_concatenation_protection() -> None:
    left = event_id({"parts": ["ab", "c"]})
    right = event_id({"parts": ["a", "bc"]})
    assert left != right

    map_left = event_id({"ab": "c"})
    map_right = event_id({"a": "bc"})
    assert map_left != map_right


def test_invalid_inputs_and_identifier_validation() -> None:
    with pytest.raises(ValueError):
        make_identifier("bad_", {"k": "v"})

    with pytest.raises(ValueError):
        event_id({"val": float("nan")})

    with pytest.raises(ValueError):
        event_id({"dt": datetime(2026, 1, 1)})  # naive datetime rejected

    valid_dt_id = event_id({"dt": datetime(2026, 1, 1, tzinfo=timezone.utc)})
    validate_identifier(valid_dt_id, expected_prefix="ev_")

    with pytest.raises(ValueError):
        validate_identifier(valid_dt_id, expected_prefix="art_")

    with pytest.raises(ValueError):
        validate_identifier("ev_nothex")


def test_bytes_decimal_and_unsupported_input_rejection() -> None:
    b_id = artifact_id({"raw": b"\x00\x01\xff", "ba": bytearray(b"abc")})
    s_id = artifact_id({"raw": "0001ff", "ba": "abc"})
    assert b_id != s_id

    d1 = event_id({"val": Decimal("1.00")})
    d2 = event_id({"val": Decimal("1")})
    assert d1 == d2

    z1 = event_id({"val": -0.0})
    z2 = event_id({"val": 0.0})
    assert z1 == z2

    with pytest.raises(ValueError):
        event_id({"val": float("inf")})

    with pytest.raises(ValueError):
        event_id({"val": Decimal("NaN")})

    with pytest.raises(TypeError):
        event_id({"obj": object()})

    with pytest.raises(TypeError):
        event_id({"c": complex(1, 2)})

    with pytest.raises(TypeError):
        make_identifier("ev_", ["not", "a", "mapping"])  # type: ignore[arg-type]


def test_decimal_context_independence_and_edge_cases() -> None:
    high_prec = Decimal("123456789012345678901234567890.123456789000")
    with localcontext() as ctx:
        ctx.prec = 2
        id_low_prec = event_id({"d": high_prec})
    with localcontext() as ctx:
        ctx.prec = 80
        id_high_prec = event_id({"d": high_prec})
    assert id_low_prec == id_high_prec

    # Trailing-zero and zero canonical equivalence, positive vs negative distinction
    assert event_id({"d": Decimal("100.0")}) == event_id({"d": Decimal("1e2")})
    assert event_id({"d": Decimal("0")}) == event_id({"d": Decimal("-0.00")})
    assert event_id({"d": Decimal("0E+5")}) == event_id({"d": Decimal("0")})
    assert event_id({"d": Decimal("1.5")}) != event_id({"d": Decimal("-1.5")})

    for non_finite in (Decimal("Infinity"), Decimal("-Infinity"), Decimal("NaN")):
        with pytest.raises(ValueError):
            event_id({"d": non_finite})


def test_enum_qualified_identity_and_datetime_representation_identity() -> None:
    class ScopeA:
        class DuplicateName(str, Enum):
            VALUE = "SAME"

    class ScopeB:
        class DuplicateName(str, Enum):
            VALUE = "SAME"

    assert event_id({"e": ScopeA.DuplicateName.VALUE}) != event_id(
        {"e": ScopeB.DuplicateName.VALUE}
    )

    # -0.0 and 0.0 float normalize to equivalent zero; distinct from int 0
    assert event_id({"z": -0.0}) == event_id({"z": 0.0})
    assert event_id({"z": 0.0}) != event_id({"z": 0})

    # Datetime identifiers preserve exact timezone-aware representation identity
    dt_utc = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    dt_ist = datetime(2026, 1, 1, 5, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert dt_utc == dt_ist  # equivalent instant
    assert event_id({"dt": dt_utc}) != event_id({"dt": dt_ist})
    assert event_id({"dt": dt_ist}) == event_id({"dt": dt_ist})
