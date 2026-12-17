"""Read-only Android SMS Provider (``mmssms.db``) database parser.

Operates strictly on verified WP4.2 ``SqliteViewPreparation`` instances and
copies prepared files into a disposable temporary directory prior to read-only
SQLite inspection (``?mode=ro``, ``uri=True``, never ``immutable=1``). Original
evidence, acquired working copies, and prepared view directories are never
modified or touched with SQLite sidecar creation.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import math
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any

from chronoforensics.contracts.enums import (
    EvidenceIntegrityStatus,
    StorageOrigin,
    SubMicrosecondPolicy,
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
    ZeroTimestampPolicy,
)
from chronoforensics.contracts.identifiers import (
    canonical_encode_value,
    event_id as make_event_id,
    timeline_entry_id as make_timeline_entry_id,
    validate_identifier,
)
from chronoforensics.contracts.models import Event, TimelineEntry
from chronoforensics.contracts.timestamps import TimestampRecord, interpret_timestamp
from chronoforensics.core.evidence_registry import EvidenceRegistry
from chronoforensics.core.integrity import (
    DEFAULT_CHUNK_SIZE,
    FileMetadataSnapshot,
    OperationAuditRecord,
    OperationOutcome,
    PathSafetyError,
    build_integrity_record,
    build_operation_audit_record,
    calculate_sha256,
    capture_file_metadata,
    validate_regular_evidence_file,
    validate_sha256_digest,
)
from chronoforensics.core.sqlite_evidence import SqliteViewPreparation

SMS_PARSER_NAME = "android_mmssms_sms"
SMS_PARSER_VERSION = "0.1.0"

REQUIRED_SMS_COLUMNS: tuple[str, ...] = ("_id", "date", "type")
IMPORTANT_SMS_COLUMNS: tuple[str, ...] = ("address", "date_sent")
OPTIONAL_SMS_COLUMNS: tuple[str, ...] = (
    "thread_id",
    "person",
    "protocol",
    "read",
    "status",
    "reply_path_present",
    "subject",
    "body",
    "service_center",
    "locked",
    "error_code",
    "creator",
    "seen",
    "subscription_id",
    "phone_id",
)

_KNOWN_SMS_COLUMN_SET: frozenset[str] = frozenset(
    (*REQUIRED_SMS_COLUMNS, *IMPORTANT_SMS_COLUMNS, *OPTIONAL_SMS_COLUMNS)
)

_INT_OPTIONAL_COLUMNS: frozenset[str] = frozenset(
    {
        "thread_id",
        "person",
        "protocol",
        "read",
        "status",
        "reply_path_present",
        "locked",
        "error_code",
        "seen",
        "subscription_id",
        "phone_id",
    }
)
_STR_OPTIONAL_COLUMNS: frozenset[str] = frozenset(
    {
        "address",
        "subject",
        "body",
        "service_center",
        "creator",
    }
)

# Android Telephony.TextBasedSmsColumns message type constants.
ANDROID_SMS_TYPE_LABELS: dict[int, str] = {
    0: "ALL",
    1: "INBOX",
    2: "SENT",
    3: "DRAFT",
    4: "OUTBOX",
    5: "FAILED",
    6: "QUEUED",
}

_SENSITIVE_COLUMNS: frozenset[str] = frozenset({"body", "subject"})


class SmsRowStatus(str, Enum):
    """Per-row parse outcome for extracted ``sms`` rows."""

    PARSED = "PARSED"
    PARTIALLY_PARSED = "PARTIALLY_PARSED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class SmsColumnSchema:
    """Single column definition retrieved from ``PRAGMA table_info("sms")``."""

    cid: int
    name: str
    declared_type: str
    notnull: bool
    default_value: str | None
    primary_key_index: int


@dataclass(frozen=True)
class SmsSchemaSummary:
    """Dynamic schema inspection summary for the Android ``sms`` table."""

    table_name: str
    columns: tuple[SmsColumnSchema, ...]
    present_column_names: tuple[str, ...]
    missing_required_columns: tuple[str, ...]
    missing_important_columns: tuple[str, ...]
    present_optional_columns: tuple[str, ...]
    missing_optional_columns: tuple[str, ...]
    unknown_columns: tuple[str, ...]
    schema_digest: str


@dataclass(frozen=True)
class SmsProvenance:
    """Row-level evidentiary provenance tracing back to source artifact and view."""

    source_artifact_id: str
    source_db_sha256: str
    evidence_view_kind: str
    view_main_db_path: str
    excludes_sidecars: bool
    source_wal_artifact_id: str | None
    source_shm_artifact_id: str | None
    table_name: str
    row_primary_key: int | None
    row_locator: str
    parser_name: str
    parser_version: str
    schema_digest: str
    storage_origin: StorageOrigin
    user_id: int | None = None

    def __post_init__(self) -> None:
        validate_identifier(self.source_artifact_id, expected_prefix="art_")
        validate_sha256_digest(self.source_db_sha256, field_name="source_db_sha256")
        if self.evidence_view_kind not in ("main_baseline", "wal_aware"):
            raise ValueError(
                f"evidence_view_kind must be 'main_baseline' or 'wal_aware', got {self.evidence_view_kind!r}"
            )
        if self.source_wal_artifact_id is not None:
            validate_identifier(self.source_wal_artifact_id, expected_prefix="art_")
        if self.source_shm_artifact_id is not None:
            validate_identifier(self.source_shm_artifact_id, expected_prefix="art_")
        if self.table_name != "sms":
            raise ValueError(f"table_name must be 'sms', got {self.table_name!r}")
        if not isinstance(self.row_locator, str) or not self.row_locator.strip():
            raise ValueError("row_locator must be a non-empty string.")
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class SmsRowRejection:
    """Explicit record for a row rejected due to structural or primary-field corruption."""

    row_locator: str
    row_index: int
    raw_primary_key_repr: str | None
    error: str
    source_artifact_id: str


def _quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _freeze_raw_sqlite_value(value: Any) -> Any:
    """Freeze raw scalar values returned by sqlite3 without changing content."""
    if value is None or isinstance(value, (bool, int, str, bytes)):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return bytes(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float returned from SQLite: {value!r}")
        return value
    return str(value)


def _normalize_raw_pairs(pairs: Iterable[tuple[str, Any]]) -> tuple[tuple[str, Any], ...]:
    items = [(str(k), _freeze_raw_sqlite_value(v)) for k, v in pairs]
    items.sort(key=lambda pair: pair[0])
    return tuple(items)


@dataclass(frozen=True)
class SmsRecord:
    """Structured read-only SMS record with preserved raw values and WP4.1 contracts."""

    event_id: str
    occurrence_timeline_entry_id: str
    sent_timeline_entry_id: str | None
    row_status: SmsRowStatus
    provenance: SmsProvenance
    sms_id: int
    raw_type: int
    type_label: str
    occurrence_timestamp: TimestampRecord
    sent_timestamp: TimestampRecord | None
    address_column_present: bool
    date_sent_column_present: bool
    address: str | None = None
    thread_id: int | None = None
    person: int | None = None
    protocol: int | None = None
    read: int | None = None
    status: int | None = None
    reply_path_present: int | None = None
    subject: str | None = None
    body: str | None = None
    service_center: str | None = None
    locked: int | None = None
    error_code: int | None = None
    creator: str | None = None
    seen: int | None = None
    subscription_id: int | None = None
    phone_id: int | None = None
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        validate_identifier(self.occurrence_timeline_entry_id, expected_prefix="te_")
        if self.sent_timeline_entry_id is not None:
            validate_identifier(self.sent_timeline_entry_id, expected_prefix="te_")
        if not isinstance(self.row_status, SmsRowStatus):
            raise TypeError("row_status must be an SmsRowStatus.")
        if self.row_status == SmsRowStatus.REJECTED:
            raise ValueError("SmsRecord cannot have row_status=REJECTED; use SmsRowRejection.")
        if not isinstance(self.provenance, SmsProvenance):
            raise TypeError("provenance must be an SmsProvenance.")
        if not isinstance(self.occurrence_timestamp, TimestampRecord):
            raise TypeError("occurrence_timestamp must be a TimestampRecord.")
        if self.sent_timestamp is not None and not isinstance(self.sent_timestamp, TimestampRecord):
            raise TypeError("sent_timestamp must be a TimestampRecord or None.")
        if self.occurrence_timestamp.source_artifact_id != self.provenance.source_artifact_id:
            raise ValueError("occurrence_timestamp.source_artifact_id must match provenance.")
        if (
            self.sent_timestamp is not None
            and self.sent_timestamp.source_artifact_id != self.provenance.source_artifact_id
        ):
            raise ValueError("sent_timestamp.source_artifact_id must match provenance.")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(
            self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns)
        )
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))

    def to_timeline_entries(self) -> tuple[TimelineEntry, ...]:
        """Materialize WP4.1 ``TimelineEntry`` records without duplicating message bodies."""
        base_attrs = {
            "parser_name": self.provenance.parser_name,
            "parser_version": self.provenance.parser_version,
            "view_kind": self.provenance.evidence_view_kind,
            "table_name": self.provenance.table_name,
            "sms_id": self.sms_id,
            "raw_type": self.raw_type,
            "type_label": self.type_label,
        }
        occ_entry = TimelineEntry(
            timeline_entry_id=self.occurrence_timeline_entry_id,
            artifact_id=self.provenance.source_artifact_id,
            timestamp=self.occurrence_timestamp,
            storage_origin=self.provenance.storage_origin,
            record_locator=f"{self.provenance.row_locator}:date",
            user_id=self.provenance.user_id,
            attributes={**base_attrs, "timestamp_field": "date"},
        )
        if self.sent_timestamp is not None and self.sent_timeline_entry_id is not None:
            sent_entry = TimelineEntry(
                timeline_entry_id=self.sent_timeline_entry_id,
                artifact_id=self.provenance.source_artifact_id,
                timestamp=self.sent_timestamp,
                storage_origin=self.provenance.storage_origin,
                record_locator=f"{self.provenance.row_locator}:date_sent",
                user_id=self.provenance.user_id,
                attributes={**base_attrs, "timestamp_field": "date_sent"},
            )
            return (occ_entry, sent_entry)
        return (occ_entry,)

    def to_event(self) -> Event:
        """Materialize a WP4.1 ``Event`` anchored to ``occurrence_timestamp`` (``date``)."""
        entries = self.to_timeline_entries()
        return Event(
            event_id=self.event_id,
            event_kind=f"android.sms.{self.type_label.lower()}",
            primary_timestamp=self.occurrence_timestamp,
            timeline_entry_ids=tuple(entry.timeline_entry_id for entry in entries),
            artifact_ids=(self.provenance.source_artifact_id,),
            storage_origin=self.provenance.storage_origin,
            user_id=self.provenance.user_id,
            attributes={
                "parser_name": self.provenance.parser_name,
                "parser_version": self.provenance.parser_version,
                "view_kind": self.provenance.evidence_view_kind,
                "table_name": self.provenance.table_name,
                "sms_id": self.sms_id,
                "raw_type": self.raw_type,
                "type_label": self.type_label,
                "row_locator": self.provenance.row_locator,
                "address_column_present": self.address_column_present,
                "date_sent_column_present": self.date_sent_column_present,
            },
        )


@dataclass(frozen=True)
class SmsParseResult:
    """Structured outcome of parsing an Android ``mmssms.db`` SQLite evidence view."""

    outcome: OperationOutcome
    parser_name: str
    parser_version: str
    evidence_view_kind: str
    source_artifact_id: str
    source_db_sha256: str
    integrity_status: EvidenceIntegrityStatus
    sqlite_version: str
    uri_used: str
    open_parameters: tuple[tuple[str, str], ...]
    database_list: tuple[tuple[int, str, str], ...]
    journal_mode: str | None
    discovered_tables: tuple[str, ...]
    schema_summary: SmsSchemaSummary | None
    rows_discovered: int
    rows_parsed: int
    rows_partially_parsed: int
    rows_rejected: int
    records: tuple[SmsRecord, ...]
    rejections: tuple[SmsRowRejection, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def to_timeline_entries(self) -> tuple[TimelineEntry, ...]:
        """Materialize deterministic WP4.1 ``TimelineEntry`` records for all extracted rows."""
        entries: list[TimelineEntry] = []
        for rec in self.records:
            entries.extend(rec.to_timeline_entries())
        return tuple(entries)

    def to_events(self) -> tuple[Event, ...]:
        """Materialize deterministic WP4.1 ``Event`` objects for all extracted rows."""
        return tuple(rec.to_event() for rec in self.records)


def _compute_schema_digest(columns: tuple[SmsColumnSchema, ...]) -> str:
    payload = [
        {
            "cid": col.cid,
            "name": col.name,
            "declared_type": col.declared_type,
            "notnull": col.notnull,
            "default_value": col.default_value,
            "primary_key_index": col.primary_key_index,
        }
        for col in columns
    ]
    return hashlib.sha256(
        canonical_encode_value({"table": "sms", "columns": payload})
    ).hexdigest()


def inspect_sms_schema(conn: sqlite3.Connection) -> tuple[tuple[str, ...], SmsSchemaSummary | None, list[str], list[str]]:
    """Inspect ``sqlite_master`` and ``PRAGMA table_info('sms')`` on a read-only connection.

    Returns:
        ``(discovered_tables, schema_summary, warnings, errors)``
    """
    warnings: list[str] = []
    errors: list[str] = []

    master_rows = conn.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name"
    ).fetchall()
    discovered_tables = tuple(
        f"{str(row[0])}:{str(row[1])}" for row in master_rows
    )

    sms_tables = [str(row[1]) for row in master_rows if str(row[0]) == "table" and str(row[1]) == "sms"]
    sms_case_variants = [
        f"{row[0]}:{row[1]}"
        for row in master_rows
        if str(row[1]).lower() == "sms" and not (str(row[0]) == "table" and str(row[1]) == "sms")
    ]

    if not sms_tables:
        if sms_case_variants:
            errors.append(
                "Unsupported or ambiguous SMS table layout: exact table 'sms' not found; "
                f"found variants {sms_case_variants}."
            )
        else:
            errors.append(
                "Required table 'sms' not found in database; discovered objects: "
                f"{list(discovered_tables)}."
            )
        return discovered_tables, None, warnings, errors

    if sms_case_variants:
        errors.append(
            "Ambiguous schema layout: found both 'sms' table and conflicting variants "
            f"{sms_case_variants}."
        )
        return discovered_tables, None, warnings, errors

    col_rows = conn.execute(f"PRAGMA table_info({_quote_sqlite_identifier('sms')})").fetchall()
    if not col_rows:
        errors.append("Table 'sms' returned zero columns from PRAGMA table_info.")
        return discovered_tables, None, warnings, errors

    parsed_cols: list[SmsColumnSchema] = []
    seen_names: set[str] = set()
    for col in col_rows:
        col_name = str(col[1])
        if not col_name or col_name in seen_names:
            errors.append(f"Invalid or duplicate column name in 'sms' schema: {col_name!r}.")
            return discovered_tables, None, warnings, errors
        seen_names.add(col_name)
        parsed_cols.append(
            SmsColumnSchema(
                cid=int(col[0]),
                name=col_name,
                declared_type=str(col[2] or ""),
                notnull=bool(col[3]),
                default_value=None if col[4] is None else str(col[4]),
                primary_key_index=int(col[5]),
            )
        )

    columns_tuple = tuple(parsed_cols)
    present_names = tuple(c.name for c in columns_tuple)
    present_set = set(present_names)

    missing_required = tuple(c for c in REQUIRED_SMS_COLUMNS if c not in present_set)
    missing_important = tuple(c for c in IMPORTANT_SMS_COLUMNS if c not in present_set)
    present_optional = tuple(c for c in OPTIONAL_SMS_COLUMNS if c in present_set)
    missing_optional = tuple(c for c in OPTIONAL_SMS_COLUMNS if c not in present_set)
    unknown_cols = tuple(c for c in present_names if c not in _KNOWN_SMS_COLUMN_SET)

    if missing_required:
        errors.append(
            "Required column(s) missing from 'sms' table: "
            + ", ".join(missing_required)
        )
    if missing_important:
        warnings.append(
            "Important SMS column(s) absent from 'sms' schema (represented explicitly as absent): "
            + ", ".join(missing_important)
        )
    if missing_optional:
        warnings.append(
            "Optional SMS column(s) absent from 'sms' schema: "
            + ", ".join(missing_optional)
        )
    if unknown_cols:
        warnings.append(
            "Additional unknown SMS column(s) preserved in raw representation without semantic interpretation: "
            + ", ".join(unknown_cols)
        )

    summary = SmsSchemaSummary(
        table_name="sms",
        columns=columns_tuple,
        present_column_names=present_names,
        missing_required_columns=missing_required,
        missing_important_columns=missing_important,
        present_optional_columns=present_optional,
        missing_optional_columns=missing_optional,
        unknown_columns=unknown_cols,
        schema_digest=_compute_schema_digest(columns_tuple),
    )
    return discovered_tables, summary, warnings, errors


def _validate_view_input(view: SqliteViewPreparation) -> None:
    if not isinstance(view, SqliteViewPreparation):
        raise TypeError(
            "parse_android_sms_view requires a prepared WP4.2 SqliteViewPreparation, "
            f"not {type(view).__name__}. Do not open raw evidence paths directly."
        )
    validate_identifier(view.source_main_artifact_id, expected_prefix="art_")
    validate_sha256_digest(view.source_main_sha256, field_name="source_main_sha256")
    if view.view_kind not in ("main_baseline", "wal_aware"):
        raise ValueError(
            f"Unsupported SqliteViewPreparation.view_kind: {view.view_kind!r}"
        )
    if view.view_kind == "main_baseline" and not view.excludes_sidecars:
        raise ValueError("main_baseline view must have excludes_sidecars=True.")
    if view.view_kind == "wal_aware" and view.excludes_sidecars:
        raise ValueError("wal_aware view must have excludes_sidecars=False.")


def _check_registry_status(
    view: SqliteViewPreparation,
    registry: EvidenceRegistry | None,
) -> tuple[EvidenceIntegrityStatus | None, str | None, str | None, str | None]:
    """Check optional registry for artifact verification status and expected sidecar hashes.

    Returns:
        ``(failure_or_unverified_status, expected_wal_sha256, expected_shm_sha256, error_message)``
    """
    if registry is None:
        return None, None, None, None

    try:
        main_art = registry.get_artifact(view.source_main_artifact_id)
    except KeyError as exc:
        return (
            EvidenceIntegrityStatus.FAILED,
            None,
            None,
            f"Source main artifact not found in supplied EvidenceRegistry: {exc}",
        )

    if main_art.sha256_digest != view.source_main_sha256:
        return (
            EvidenceIntegrityStatus.FAILED,
            None,
            None,
            "Prepared view source_main_sha256 does not match registered Artifact digest.",
        )
    if main_art.integrity_status == EvidenceIntegrityStatus.UNVERIFIED:
        return (
            EvidenceIntegrityStatus.UNVERIFIED,
            None,
            None,
            "Source main Artifact integrity_status is UNVERIFIED.",
        )
    if main_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
        return (
            main_art.integrity_status,
            None,
            None,
            f"Source main Artifact integrity_status is {main_art.integrity_status.value}.",
        )

    expected_wal_sha: str | None = None
    expected_shm_sha: str | None = None
    if not view.excludes_sidecars:
        if view.source_wal_artifact_id is not None:
            try:
                wal_art = registry.get_artifact(view.source_wal_artifact_id)
            except KeyError as exc:
                return (
                    EvidenceIntegrityStatus.FAILED,
                    None,
                    None,
                    f"Source WAL artifact missing from EvidenceRegistry: {exc}",
                )
            if wal_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
                return (
                    wal_art.integrity_status,
                    None,
                    None,
                    f"Source WAL Artifact integrity_status is {wal_art.integrity_status.value}.",
                )
            expected_wal_sha = wal_art.sha256_digest
        if view.source_shm_artifact_id is not None:
            try:
                shm_art = registry.get_artifact(view.source_shm_artifact_id)
            except KeyError as exc:
                return (
                    EvidenceIntegrityStatus.FAILED,
                    None,
                    None,
                    f"Source SHM artifact missing from EvidenceRegistry: {exc}",
                )
            if shm_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
                return (
                    shm_art.integrity_status,
                    None,
                    None,
                    f"Source SHM Artifact integrity_status is {shm_art.integrity_status.value}.",
                )
            expected_shm_sha = shm_art.sha256_digest

    return None, expected_wal_sha, expected_shm_sha, None


def _parse_sms_timestamp_field(
    *,
    raw_value: Any,
    raw_field_name: str,
    source_artifact_id: str,
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[TimestampRecord | None, list[str], list[str], bool]:
    """Parse an Android millisecond epoch timestamp field without dropping raw inputs.

    Returns:
        ``(record_or_none, warnings, errors, scalar_unsupported)``
    """
    warnings: list[str] = []
    errors: list[str] = []

    if isinstance(raw_value, (bytes, bytearray, memoryview, bool)) or (
        isinstance(raw_value, float) and not math.isfinite(raw_value)
    ):
        type_name = type(raw_value).__name__
        errors.append(
            f"Column '{raw_field_name}' contains unsupported SQLite value type {type_name}."
        )
        return None, warnings, errors, True

    ts = interpret_timestamp(
        raw_value=raw_value,
        raw_field_name=f"sms.{raw_field_name}",
        source_artifact_id=source_artifact_id,
        unit=TimestampUnit.MILLISECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        zero_policy=zero_policy,
        sub_microsecond_policy=sub_microsecond_policy,
    )

    if ts.status == TimestampInterpretationStatus.NULL:
        if raw_field_name == "date":
            warnings.append("sms.date is SQL NULL; normalized timestamp unavailable.")
    elif ts.interpretation_method in (
        "numeric_validation_failed",
        "range_overflow",
        "sub_microsecond_rejected",
    ):
        errors.append(
            f"Column '{raw_field_name}' timestamp conversion failed ({ts.interpretation_method}): "
            f"{ts.interpretation_note or 'uninterpreted'}"
        )
    elif ts.status == TimestampInterpretationStatus.VALID_NUMERIC and ts.normalized_utc is not None:
        if ts.normalized_utc < datetime(1970, 1, 1, tzinfo=timezone.utc):
            warnings.append(
                f"sms.{raw_field_name} has negative raw value {ts.raw_value!r} (pre-1970 UTC)."
            )

    return ts, warnings, errors, False


def _validate_optional_int(
    col_name: str, raw_val: Any, row_errors: list[str]
) -> int | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, bool) or not isinstance(raw_val, int):
        row_errors.append(
            f"Optional column '{col_name}' expected integer or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _validate_optional_str(
    col_name: str, raw_val: Any, row_errors: list[str]
) -> str | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, (bytes, bytearray, memoryview, bool)) or not isinstance(raw_val, str):
        # Never expose message body contents in error strings.
        row_errors.append(
            f"Optional column '{col_name}' expected text or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _build_sms_row(
    *,
    row_index: int,
    raw_row_map: Mapping[str, Any],
    schema: SmsSchemaSummary,
    provenance_template: dict[str, Any],
    seen_ids: set[int],
    date_zero_policy: ZeroTimestampPolicy,
    date_sent_zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[SmsRecord | None, SmsRowRejection | None]:
    raw_id = raw_row_map["_id"]
    fallback_locator = f"sqlite:sms:row_index={row_index}"
    source_artifact_id = provenance_template["source_artifact_id"]

    if isinstance(raw_id, bool) or not isinstance(raw_id, int):
        raw_pk_repr = None if raw_id is None else f"<{type(raw_id).__name__}>"
        return None, SmsRowRejection(
            row_locator=fallback_locator,
            row_index=row_index,
            raw_primary_key_repr=raw_pk_repr,
            error=f"Invalid or missing primary key '_id': expected int, got {type(raw_id).__name__}.",
            source_artifact_id=source_artifact_id,
        )

    if raw_id in seen_ids:
        return None, SmsRowRejection(
            row_locator=f"sqlite:sms:_id={raw_id}:row_index={row_index}",
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error=f"Duplicate '_id' primary key value {raw_id} in table 'sms'.",
            source_artifact_id=source_artifact_id,
        )
    seen_ids.add(raw_id)
    row_locator = f"sqlite:sms:_id={raw_id}"

    raw_type = raw_row_map["type"]
    if isinstance(raw_type, bool) or not isinstance(raw_type, int):
        return None, SmsRowRejection(
            row_locator=row_locator,
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error=f"Invalid or NULL required column 'type': expected int, got {type(raw_type).__name__}.",
            source_artifact_id=source_artifact_id,
        )

    row_warnings: list[str] = []
    row_errors: list[str] = []

    if raw_type in ANDROID_SMS_TYPE_LABELS:
        type_label = ANDROID_SMS_TYPE_LABELS[raw_type]
    else:
        type_label = "UNKNOWN_SMS_TYPE"
        row_warnings.append(f"Unknown Android SMS type integer preserved verbatim: type={raw_type}.")

    # Parse occurrence timestamp ('date')
    occ_ts, occ_warn, occ_err, occ_unsupported = _parse_sms_timestamp_field(
        raw_value=raw_row_map["date"],
        raw_field_name="date",
        source_artifact_id=source_artifact_id,
        zero_policy=date_zero_policy,
        sub_microsecond_policy=sub_microsecond_policy,
    )
    row_warnings.extend(occ_warn)
    row_errors.extend(occ_err)
    if occ_unsupported or occ_ts is None:
        return None, SmsRowRejection(
            row_locator=row_locator,
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error="; ".join(occ_err) if occ_err else "Unsupported 'date' value.",
            source_artifact_id=source_artifact_id,
        )

    # Parse optional/important 'date_sent' independently
    date_sent_present = "date_sent" in raw_row_map
    sent_ts: TimestampRecord | None = None
    if date_sent_present:
        sent_ts, sent_warn, sent_err, _ = _parse_sms_timestamp_field(
            raw_value=raw_row_map["date_sent"],
            raw_field_name="date_sent",
            source_artifact_id=source_artifact_id,
            zero_policy=date_sent_zero_policy,
            sub_microsecond_policy=sub_microsecond_policy,
        )
        row_warnings.extend(sent_warn)
        row_errors.extend(sent_err)

    # Validate typed optional fields without altering raw_columns or leaking message bodies.
    address_present = "address" in raw_row_map
    parsed_optionals: dict[str, Any] = {}
    for col_name in (*IMPORTANT_SMS_COLUMNS, *OPTIONAL_SMS_COLUMNS):
        if col_name == "date_sent" or col_name not in raw_row_map:
            continue
        raw_val = raw_row_map[col_name]
        if col_name in _INT_OPTIONAL_COLUMNS:
            parsed_optionals[col_name] = _validate_optional_int(col_name, raw_val, row_errors)
        elif col_name in _STR_OPTIONAL_COLUMNS:
            parsed_optionals[col_name] = _validate_optional_str(col_name, raw_val, row_errors)

    raw_columns_pairs = _normalize_raw_pairs(raw_row_map.items())
    extra_pairs = _normalize_raw_pairs(
        (col, val) for col, val in raw_row_map.items() if col in schema.unknown_columns
    )

    provenance = SmsProvenance(
        source_artifact_id=provenance_template["source_artifact_id"],
        source_db_sha256=provenance_template["source_db_sha256"],
        evidence_view_kind=provenance_template["evidence_view_kind"],
        view_main_db_path=provenance_template["view_main_db_path"],
        excludes_sidecars=provenance_template["excludes_sidecars"],
        source_wal_artifact_id=provenance_template["source_wal_artifact_id"],
        source_shm_artifact_id=provenance_template["source_shm_artifact_id"],
        table_name="sms",
        row_primary_key=raw_id,
        row_locator=row_locator,
        parser_name=SMS_PARSER_NAME,
        parser_version=SMS_PARSER_VERSION,
        schema_digest=schema.schema_digest,
        storage_origin=provenance_template["storage_origin"],
        user_id=provenance_template["user_id"],
    )

    id_base = {
        "parser_name": SMS_PARSER_NAME,
        "parser_version": SMS_PARSER_VERSION,
        "source_artifact_id": provenance.source_artifact_id,
        "source_db_sha256": provenance.source_db_sha256,
        "evidence_view_kind": provenance.evidence_view_kind,
        "excludes_sidecars": provenance.excludes_sidecars,
        "source_wal_artifact_id": provenance.source_wal_artifact_id,
        "source_shm_artifact_id": provenance.source_shm_artifact_id,
        "table_name": "sms",
        "schema_digest": schema.schema_digest,
        "row_primary_key": raw_id,
        "row_locator": row_locator,
        "raw_columns": [[k, v] for k, v in raw_columns_pairs],
    }

    ev_id = make_event_id(id_base)
    occ_te_id = make_timeline_entry_id({**id_base, "timestamp_field": "date"})
    sent_te_id = (
        make_timeline_entry_id({**id_base, "timestamp_field": "date_sent"})
        if sent_ts is not None
        else None
    )

    row_status = SmsRowStatus.PARTIALLY_PARSED if row_errors else SmsRowStatus.PARSED
    record = SmsRecord(
        event_id=ev_id,
        occurrence_timeline_entry_id=occ_te_id,
        sent_timeline_entry_id=sent_te_id,
        row_status=row_status,
        provenance=provenance,
        sms_id=raw_id,
        raw_type=raw_type,
        type_label=type_label,
        occurrence_timestamp=occ_ts,
        sent_timestamp=sent_ts,
        address_column_present=address_present,
        date_sent_column_present=date_sent_present,
        address=parsed_optionals.get("address"),
        thread_id=parsed_optionals.get("thread_id"),
        person=parsed_optionals.get("person"),
        protocol=parsed_optionals.get("protocol"),
        read=parsed_optionals.get("read"),
        status=parsed_optionals.get("status"),
        reply_path_present=parsed_optionals.get("reply_path_present"),
        subject=parsed_optionals.get("subject"),
        body=parsed_optionals.get("body"),
        service_center=parsed_optionals.get("service_center"),
        locked=parsed_optionals.get("locked"),
        error_code=parsed_optionals.get("error_code"),
        creator=parsed_optionals.get("creator"),
        seen=parsed_optionals.get("seen"),
        subscription_id=parsed_optionals.get("subscription_id"),
        phone_id=parsed_optionals.get("phone_id"),
        raw_columns=raw_columns_pairs,
        extra_raw_columns=extra_pairs,
        warnings=row_warnings,
        errors=row_errors,
    )
    return record, None


def _fail_result(
    *,
    outcome: OperationOutcome,
    integrity_status: EvidenceIntegrityStatus,
    view: SqliteViewPreparation,
    started_utc: datetime,
    errors: list[str],
    warnings: list[str],
    limitations: list[str],
    uri_used: str = "",
    database_list: Sequence[tuple[int, str, str]] = (),
    journal_mode: str | None = None,
    discovered_tables: tuple[str, ...] = (),
    schema_summary: SmsSchemaSummary | None = None,
    user_id: int | None = None,
) -> SmsParseResult:
    completed_utc = datetime.now(timezone.utc)
    input_ids = [
        art_id
        for art_id in (
            view.source_main_artifact_id,
            view.source_wal_artifact_id,
            view.source_shm_artifact_id,
        )
        if art_id is not None
    ]
    audit = build_operation_audit_record(
        operation_type="parse_android_sms",
        outcome=outcome,
        input_artifact_ids=input_ids,
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=integrity_status.value,
        include_sqlite_version=True,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": SMS_PARSER_NAME,
            "parser_version": SMS_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "sms",
            "user_id": user_id,
            "rows_discovered": 0,
            "rows_parsed": 0,
            "rows_partially_parsed": 0,
            "rows_rejected": 0,
        },
    )
    return SmsParseResult(
        outcome=outcome,
        parser_name=SMS_PARSER_NAME,
        parser_version=SMS_PARSER_VERSION,
        evidence_view_kind=view.view_kind,
        source_artifact_id=view.source_main_artifact_id,
        source_db_sha256=view.source_main_sha256,
        integrity_status=integrity_status,
        sqlite_version=sqlite3.sqlite_version,
        uri_used=uri_used,
        open_parameters=(("mode", "ro"),),
        database_list=tuple(database_list),
        journal_mode=journal_mode,
        discovered_tables=discovered_tables,
        schema_summary=schema_summary,
        rows_discovered=0,
        rows_parsed=0,
        rows_partially_parsed=0,
        rows_rejected=0,
        records=(),
        rejections=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def parse_android_sms_view(
    view: SqliteViewPreparation,
    *,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    date_zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    date_sent_zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    sub_microsecond_policy: SubMicrosecondPolicy = SubMicrosecondPolicy.REJECT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> SmsParseResult:
    """Parse Android ``mmssms.db`` (``sms`` table) from a verified WP4.2 SQLite view.

    Args:
        view: Prepared WP4.2 ``SqliteViewPreparation`` (``main_baseline`` or ``wal_aware``).
            Raw filesystem paths are rejected; the view itself is never opened
            directly by SQLite and is copied into an isolated disposable directory.
        registry: Optional ``EvidenceRegistry`` used to cross-verify registered
            ``Artifact`` verification states and sidecar SHA-256 digests.
        user_id: Optional non-negative Android user profile ID if known externally.
        date_zero_policy: Explicit WP4.1 ``ZeroTimestampPolicy`` for ``sms.date``.
        date_sent_zero_policy: Explicit WP4.1 ``ZeroTimestampPolicy`` for ``sms.date_sent``.
        sub_microsecond_policy: Explicit WP4.1 ``SubMicrosecondPolicy``.
        chunk_size: Bounded SHA-256 read chunk size.
    """
    _validate_view_input(view)
    if not isinstance(date_zero_policy, ZeroTimestampPolicy):
        raise TypeError("date_zero_policy must be a ZeroTimestampPolicy.")
    if not isinstance(date_sent_zero_policy, ZeroTimestampPolicy):
        raise TypeError("date_sent_zero_policy must be a ZeroTimestampPolicy.")
    if not isinstance(sub_microsecond_policy, SubMicrosecondPolicy):
        raise TypeError("sub_microsecond_policy must be a SubMicrosecondPolicy.")
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 0
    ):
        raise ValueError("user_id must be a non-negative integer or None.")

    started_utc = datetime.now(timezone.utc)
    errors: list[str] = []
    warnings: list[str] = []
    limitations: list[str] = list(view.limitations)
    limitations.extend(
        [
            "Android SMS Provider schemas vary across Android versions and OEM builds; parsed output reflects observed columns only.",
            "sms.date_sent is preserved independently of sms.date and is not universally asserted to represent SMSC time.",
            "SMS database records do not establish physical human authorship, sending, or reading actions.",
            "Device clock correction is deferred and not applied during WP4.3.1 parsing.",
        ]
    )

    # 1. Optional cross-check against EvidenceRegistry
    reg_bad_status, expected_wal_sha, expected_shm_sha, reg_err = _check_registry_status(
        view, registry
    )
    if reg_bad_status is not None:
        outcome = (
            OperationOutcome.UNVERIFIED
            if reg_bad_status == EvidenceIntegrityStatus.UNVERIFIED
            else OperationOutcome.FAILED
        )
        return _fail_result(
            outcome=outcome,
            integrity_status=reg_bad_status,
            view=view,
            started_utc=started_utc,
            errors=[reg_err or "Registry verification rejected evidence view."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )

    # 2. Verify view main DB file integrity & stability prior to disposable copy
    main_integrity = build_integrity_record(
        view.main_db_path,
        expected_digest=view.source_main_sha256,
        chunk_size=chunk_size,
    )
    if main_integrity.status == EvidenceIntegrityStatus.UNVERIFIED:
        return _fail_result(
            outcome=OperationOutcome.UNVERIFIED,
            integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
            view=view,
            started_utc=started_utc,
            errors=[main_integrity.error or "View main DB unstable during verification."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )
    if main_integrity.status != EvidenceIntegrityStatus.VERIFIED:
        return _fail_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=main_integrity.status,
            view=view,
            started_utc=started_utc,
            errors=[main_integrity.error or "View main DB failed integrity verification."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )

    pre_view_snapshots: dict[str, FileMetadataSnapshot] = {}
    if main_integrity.post_stat is not None:
        pre_view_snapshots["main"] = main_integrity.post_stat

    # Verify sidecar files if view is WAL-aware
    wal_sha_for_disp: str | None = None
    shm_sha_for_disp: str | None = None
    if not view.excludes_sidecars:
        for role, sidecar_path, expected_sidecar_sha in (
            ("wal", view.wal_path, expected_wal_sha),
            ("shm", view.shm_path, expected_shm_sha),
        ):
            if sidecar_path is None:
                continue
            if expected_sidecar_sha is not None:
                sc_rec = build_integrity_record(
                    sidecar_path,
                    expected_digest=expected_sidecar_sha,
                    chunk_size=chunk_size,
                )
                if sc_rec.status == EvidenceIntegrityStatus.UNVERIFIED:
                    return _fail_result(
                        outcome=OperationOutcome.UNVERIFIED,
                        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
                        view=view,
                        started_utc=started_utc,
                        errors=[sc_rec.error or f"View {role} sidecar unstable."],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                if sc_rec.status != EvidenceIntegrityStatus.VERIFIED:
                    return _fail_result(
                        outcome=OperationOutcome.FAILED,
                        integrity_status=sc_rec.status,
                        view=view,
                        started_utc=started_utc,
                        errors=[sc_rec.error or f"View {role} sidecar verification failed."],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                if sc_rec.post_stat is not None:
                    pre_view_snapshots[role] = sc_rec.post_stat
                if role == "wal":
                    wal_sha_for_disp = sc_rec.sha256_digest
                else:
                    shm_sha_for_disp = sc_rec.sha256_digest
            else:
                try:
                    pre_stat = capture_file_metadata(sidecar_path)
                    sc_sha = calculate_sha256(sidecar_path, chunk_size=chunk_size)
                    post_stat = capture_file_metadata(sidecar_path)
                except (OSError, PathSafetyError) as exc:
                    return _fail_result(
                        outcome=OperationOutcome.FAILED,
                        integrity_status=EvidenceIntegrityStatus.FAILED,
                        view=view,
                        started_utc=started_utc,
                        errors=[f"View {role} sidecar inaccessible: {exc}"],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                if pre_stat.stability_key() != post_stat.stability_key():
                    return _fail_result(
                        outcome=OperationOutcome.UNVERIFIED,
                        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
                        view=view,
                        started_utc=started_utc,
                        errors=[f"View {role} sidecar metadata changed during verification."],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                pre_view_snapshots[role] = post_stat
                if role == "wal":
                    wal_sha_for_disp = sc_sha
                else:
                    shm_sha_for_disp = sc_sha

    # Determine honest row StorageOrigin
    if view.excludes_sidecars or view.wal_path is None:
        row_storage_origin = StorageOrigin.SQLITE_MAIN
    else:
        row_storage_origin = StorageOrigin.UNKNOWN
        limitations.append(
            "WAL-aware read-only SQLite query merges main pages and committed WAL frames "
            "without per-row frame origin attribution in WP4.3.1; row StorageOrigin is UNKNOWN."
        )

    database_list: list[tuple[int, str, str]] = []
    journal_mode: str | None = None
    discovered_tables: tuple[str, ...] = ()
    schema_summary: SmsSchemaSummary | None = None
    records: list[SmsRecord] = []
    rejections: list[SmsRowRejection] = []
    rows_discovered = 0
    uri_used = ""

    # 3. Copy verified view into disposable directory so preserved view files are never touched by SQLite.
    with tempfile.TemporaryDirectory(prefix="chrono_sms_parse_") as disp_dir:
        disp_root = Path(disp_dir)
        disp_db = disp_root / Path(view.main_db_path).name
        try:
            shutil.copyfile(view.main_db_path, disp_db)
            if calculate_sha256(disp_db, chunk_size=chunk_size) != view.source_main_sha256:
                raise ValueError("Disposable DB copy SHA-256 mismatch.")
            if not view.excludes_sidecars:
                if view.wal_path is not None:
                    disp_wal = disp_root / Path(view.wal_path).name
                    shutil.copyfile(view.wal_path, disp_wal)
                    if (
                        wal_sha_for_disp is not None
                        and calculate_sha256(disp_wal, chunk_size=chunk_size) != wal_sha_for_disp
                    ):
                        raise ValueError("Disposable WAL copy SHA-256 mismatch.")
                if view.shm_path is not None:
                    disp_shm = disp_root / Path(view.shm_path).name
                    shutil.copyfile(view.shm_path, disp_shm)
                    if (
                        shm_sha_for_disp is not None
                        and calculate_sha256(disp_shm, chunk_size=chunk_size) != shm_sha_for_disp
                    ):
                        raise ValueError("Disposable SHM copy SHA-256 mismatch.")
        except (OSError, PathSafetyError, ValueError) as exc:
            return _fail_result(
                outcome=OperationOutcome.FAILED,
                integrity_status=EvidenceIntegrityStatus.FAILED,
                view=view,
                started_utc=started_utc,
                errors=[f"Failed to stage verified disposable copy: {exc}"],
                warnings=warnings,
                limitations=limitations,
                user_id=user_id,
            )

        uri_used = f"{disp_db.as_uri()}?mode=ro"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(uri_used, uri=True)
            conn.row_factory = None
            database_list = [
                (int(row[0]), str(row[1]), str(row[2]))
                for row in conn.execute("PRAGMA database_list").fetchall()
            ]
            jm_row = conn.execute("PRAGMA journal_mode").fetchone()
            journal_mode = str(jm_row[0]) if jm_row is not None else None

            discovered_tables, schema_summary, schema_warnings, schema_errors = inspect_sms_schema(
                conn
            )
            warnings.extend(schema_warnings)
            errors.extend(schema_errors)

            if schema_summary is not None and not schema_summary.missing_required_columns:
                col_select = ", ".join(
                    _quote_sqlite_identifier(col_name)
                    for col_name in schema_summary.present_column_names
                )
                cursor = conn.execute(
                    f"SELECT {col_select} FROM {_quote_sqlite_identifier('sms')} "
                    f"ORDER BY {_quote_sqlite_identifier('_id')} ASC"
                )
                all_rows = cursor.fetchall()
                rows_discovered = len(all_rows)
                provenance_template = {
                    "source_artifact_id": view.source_main_artifact_id,
                    "source_db_sha256": view.source_main_sha256,
                    "evidence_view_kind": view.view_kind,
                    "view_main_db_path": view.main_db_path,
                    "excludes_sidecars": view.excludes_sidecars,
                    "source_wal_artifact_id": view.source_wal_artifact_id,
                    "source_shm_artifact_id": view.source_shm_artifact_id,
                    "storage_origin": row_storage_origin,
                    "user_id": user_id,
                }
                seen_ids: set[int] = set()
                for idx, row_vals in enumerate(all_rows):
                    row_map = dict(zip(schema_summary.present_column_names, row_vals))
                    rec, rej = _build_sms_row(
                        row_index=idx,
                        raw_row_map=row_map,
                        schema=schema_summary,
                        provenance_template=provenance_template,
                        seen_ids=seen_ids,
                        date_zero_policy=date_zero_policy,
                        date_sent_zero_policy=date_sent_zero_policy,
                        sub_microsecond_policy=sub_microsecond_policy,
                    )
                    if rec is not None:
                        records.append(rec)
                    if rej is not None:
                        rejections.append(rej)
                        errors.append(f"[{rej.row_locator}] {rej.error}")
        except sqlite3.Error as exc:
            errors.append(f"SQLite read-only inspection/parsing failed: {exc}")
        finally:
            if conn is not None:
                conn.close()

    # 4. Post-parse stability check on the prepared view files
    view_stable = True
    for role, file_path in (
        ("main", view.main_db_path),
        ("wal", None if view.excludes_sidecars else view.wal_path),
        ("shm", None if view.excludes_sidecars else view.shm_path),
    ):
        if file_path is not None and role in pre_view_snapshots:
            try:
                post_snap = capture_file_metadata(file_path)
                if post_snap.stability_key() != pre_view_snapshots[role].stability_key():
                    view_stable = False
                    errors.append(f"Prepared view {role} file changed metadata during parsing.")
            except (OSError, PathSafetyError) as exc:
                view_stable = False
                errors.append(f"Prepared view {role} post-parse verification failed: {exc}")

    records.sort(key=lambda r: r.sms_id)
    rows_parsed = sum(1 for r in records if r.row_status == SmsRowStatus.PARSED)
    rows_partially_parsed = sum(
        1 for r in records if r.row_status == SmsRowStatus.PARTIALLY_PARSED
    )
    rows_rejected = len(rejections)

    final_integrity = main_integrity.status
    if not view_stable:
        final_integrity = EvidenceIntegrityStatus.UNVERIFIED
        outcome = OperationOutcome.UNVERIFIED
    elif schema_summary is None or schema_summary.missing_required_columns:
        outcome = OperationOutcome.FAILED
    elif errors and not records and rows_discovered > 0:
        outcome = OperationOutcome.FAILED
    elif errors and not records and rows_discovered == 0:
        # e.g. SQLite query failed after schema inspection
        outcome = OperationOutcome.FAILED
    elif rows_partially_parsed > 0 or rows_rejected > 0 or errors:
        outcome = OperationOutcome.PARTIAL
    else:
        outcome = OperationOutcome.SUCCESS

    completed_utc = datetime.now(timezone.utc)
    input_ids = [
        art_id
        for art_id in (
            view.source_main_artifact_id,
            view.source_wal_artifact_id,
            view.source_shm_artifact_id,
        )
        if art_id is not None
    ]
    audit = build_operation_audit_record(
        operation_type="parse_android_sms",
        outcome=outcome,
        input_artifact_ids=input_ids,
        output_artifact_ids=(),
        started_utc=started_utc,
        completed_utc=completed_utc,
        verification_outcome=final_integrity.value,
        include_sqlite_version=True,
        errors=errors,
        limitations=limitations,
        parameters={
            "parser_name": SMS_PARSER_NAME,
            "parser_version": SMS_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "sms",
            "schema_digest": schema_summary.schema_digest if schema_summary is not None else None,
            "user_id": user_id,
            "rows_discovered": rows_discovered,
            "rows_parsed": rows_parsed,
            "rows_partially_parsed": rows_partially_parsed,
            "rows_rejected": rows_rejected,
            "warnings_count": len(warnings),
        },
    )

    return SmsParseResult(
        outcome=outcome,
        parser_name=SMS_PARSER_NAME,
        parser_version=SMS_PARSER_VERSION,
        evidence_view_kind=view.view_kind,
        source_artifact_id=view.source_main_artifact_id,
        source_db_sha256=view.source_main_sha256,
        integrity_status=final_integrity,
        sqlite_version=sqlite3.sqlite_version,
        uri_used=uri_used,
        open_parameters=(("mode", "ro"),),
        database_list=tuple(database_list),
        journal_mode=journal_mode,
        discovered_tables=discovered_tables,
        schema_summary=schema_summary,
        rows_discovered=rows_discovered,
        rows_parsed=rows_parsed,
        rows_partially_parsed=rows_partially_parsed,
        rows_rejected=rows_rejected,
        records=tuple(records),
        rejections=tuple(rejections),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "ANDROID_SMS_TYPE_LABELS",
    "IMPORTANT_SMS_COLUMNS",
    "OPTIONAL_SMS_COLUMNS",
    "REQUIRED_SMS_COLUMNS",
    "SMS_PARSER_NAME",
    "SMS_PARSER_VERSION",
    "SmsColumnSchema",
    "SmsParseResult",
    "SmsProvenance",
    "SmsRecord",
    "SmsRowRejection",
    "SmsRowStatus",
    "SmsSchemaSummary",
    "inspect_sms_schema",
    "parse_android_sms_view",
]
