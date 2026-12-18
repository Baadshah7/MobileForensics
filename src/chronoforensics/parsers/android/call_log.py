"""Read-only Android Call Log Provider (``calllog.db``) database parser.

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
    validate_sha256_digest,
)
from chronoforensics.core.sqlite_evidence import SqliteViewPreparation

CALL_LOG_PARSER_NAME = "android_call_log"
CALL_LOG_PARSER_VERSION = "0.1.0"

REQUIRED_CALL_LOG_COLUMNS: tuple[str, ...] = ("_id", "date", "type")
IMPORTANT_CALL_LOG_COLUMNS: tuple[str, ...] = ("number", "duration")
OPTIONAL_CALL_LOG_COLUMNS: tuple[str, ...] = (
    "presentation",
    "subscription_id",
    "phone_account_component_name",
    "phone_account_id",
    "features",
    "geocoded_location",
    "countryiso",
    "name",
    "numbertype",
    "numberlabel",
    "new",
    "is_read",
    "is_voicemail",
    "via_number",
    "transcription",
    "block_reason",
    "call_screening_app_name",
    "call_screening_component_name",
    "post_dial_digits",
    "add_for_all_users",
    "missed_reason",
    "priority",
    "subject",
    "last_modified",
    "composer_photo_uri",
    "location",
)

_KNOWN_CALL_LOG_COLUMN_SET: frozenset[str] = frozenset(
    (*REQUIRED_CALL_LOG_COLUMNS, *IMPORTANT_CALL_LOG_COLUMNS, *OPTIONAL_CALL_LOG_COLUMNS)
)

_INT_OPTIONAL_COLUMNS: frozenset[str] = frozenset(
    {
        "features",
        "numbertype",
        "new",
        "is_read",
        "is_voicemail",
        "block_reason",
        "add_for_all_users",
        "missed_reason",
        "priority",
    }
)
_STR_OPTIONAL_COLUMNS: frozenset[str] = frozenset(
    {
        "number",
        "phone_account_component_name",
        "phone_account_id",
        "geocoded_location",
        "countryiso",
        "name",
        "numberlabel",
        "via_number",
        "transcription",
        "call_screening_app_name",
        "call_screening_component_name",
        "post_dial_digits",
        "subject",
        "composer_photo_uri",
    }
)
_INT_OR_STR_OPTIONAL_COLUMNS: frozenset[str] = frozenset({"subscription_id", "location"})

# Conventional Android CallLog.Calls.TYPE values (reference concepts; version/OEM dependent).
ANDROID_CALL_TYPE_LABELS: dict[int, str] = {
    1: "INCOMING_TYPE",
    2: "OUTGOING_TYPE",
    3: "MISSED_TYPE",
    4: "VOICEMAIL_TYPE",
    5: "REJECTED_TYPE",
    6: "BLOCKED_TYPE",
    7: "ANSWERED_EXTERNALLY_TYPE",
}

# Conventional Android CallLog.Calls.NUMBER_PRESENTATION values.
ANDROID_CALL_PRESENTATION_LABELS: dict[int, str] = {
    1: "PRESENTATION_ALLOWED",
    2: "PRESENTATION_RESTRICTED",
    3: "PRESENTATION_UNKNOWN",
    4: "PRESENTATION_PAYPHONE",
    5: "PRESENTATION_UNAVAILABLE",
}

_INT64_MAX = (1 << 63) - 1

_SENSITIVE_COLUMNS: frozenset[str] = frozenset(
    {
        "number",
        "via_number",
        "post_dial_digits",
        "name",
        "transcription",
        "subject",
        "geocoded_location",
        "composer_photo_uri",
    }
)


class CallLogRowStatus(str, Enum):
    """Per-row parse outcome for extracted ``calls`` rows."""

    PARSED = "PARSED"
    PARTIALLY_PARSED = "PARTIALLY_PARSED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class CallLogColumnSchema:
    """Single column definition retrieved from ``PRAGMA table_info("calls")``."""

    cid: int
    name: str
    declared_type: str
    notnull: bool
    default_value: str | None
    primary_key_index: int


@dataclass(frozen=True)
class CallLogForeignKeySchema:
    """Declared SQLite foreign-key relationship from ``PRAGMA foreign_key_list("calls")``."""

    fk_id: int
    seq: int
    target_table: str
    from_column: str
    to_column: str
    on_update: str
    on_delete: str


@dataclass(frozen=True)
class CallLogSchemaSummary:
    """Dynamic schema inspection summary for the Android ``calls`` table."""

    table_name: str
    columns: tuple[CallLogColumnSchema, ...]
    present_column_names: tuple[str, ...]
    missing_required_columns: tuple[str, ...]
    missing_important_columns: tuple[str, ...]
    present_optional_columns: tuple[str, ...]
    missing_optional_columns: tuple[str, ...]
    unknown_columns: tuple[str, ...]
    declared_foreign_keys: tuple[CallLogForeignKeySchema, ...]
    shadow_table_observed: bool
    schema_digest: str


@dataclass(frozen=True)
class CallLogDurationValue:
    """Duration value (``calls.duration`` in seconds) separated from epoch timestamps.

    Duration is never passed through epoch timestamp conversion and does not
    independently prove human conversation, call audibility, or foreground UI.
    """

    raw_value: Any
    raw_field_name: str
    unit: TimestampUnit
    seconds: int | None
    status: str
    note: str | None = None

    def __post_init__(self) -> None:
        if self.unit != TimestampUnit.SECONDS:
            raise ValueError(f"CallLogDurationValue unit must be SECONDS, got {self.unit!r}")


@dataclass(frozen=True)
class CallLogProvenance:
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
        if self.table_name != "calls":
            raise ValueError(f"table_name must be 'calls', got {self.table_name!r}")
        if not isinstance(self.row_locator, str) or not self.row_locator.strip():
            raise ValueError("row_locator must be a non-empty string.")
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class CallLogRowRejection:
    """Explicit record for a row rejected due to structural or primary-field corruption."""

    row_locator: str
    row_index: int
    raw_primary_key_repr: str | None
    error: str
    source_artifact_id: str


def _quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _freeze_raw_sqlite_value(value: Any) -> Any:
    """Freeze raw scalar values returned by sqlite3 without altering content."""
    if value is None or isinstance(value, (bool, int, str, bytes)):
        return value
    if isinstance(value, (bytearray, memoryview)):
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
class AndroidCallLogRecord:
    """Structured read-only Android Call Log record preserving raw values and provenance."""

    event_id: str
    occurrence_timeline_entry_id: str
    last_modified_timeline_entry_id: str | None
    row_status: CallLogRowStatus
    provenance: CallLogProvenance
    call_id: int
    raw_type: int
    type_label: str | None
    occurrence_timestamp: TimestampRecord
    last_modified_timestamp: TimestampRecord | None
    duration: CallLogDurationValue
    number_column_present: bool
    duration_column_present: bool
    last_modified_column_present: bool
    number: str | None = None
    raw_presentation: int | None = None
    presentation_label: str | None = None
    subscription_id: int | str | None = None
    phone_account_component_name: str | None = None
    phone_account_id: str | None = None
    features: int | None = None
    geocoded_location: str | None = None
    countryiso: str | None = None
    name: str | None = None
    numbertype: int | None = None
    numberlabel: str | None = None
    new: int | None = None
    is_read: int | None = None
    is_voicemail: int | None = None
    via_number: str | None = None
    transcription: str | None = None
    block_reason: int | None = None
    call_screening_app_name: str | None = None
    call_screening_component_name: str | None = None
    post_dial_digits: str | None = None
    add_for_all_users: int | None = None
    missed_reason: int | None = None
    priority: int | None = None
    subject: str | None = None
    composer_photo_uri: str | None = None
    location: int | str | None = None
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        validate_identifier(self.occurrence_timeline_entry_id, expected_prefix="te_")
        if self.last_modified_timeline_entry_id is not None:
            validate_identifier(self.last_modified_timeline_entry_id, expected_prefix="te_")
        if not isinstance(self.row_status, CallLogRowStatus):
            raise TypeError("row_status must be a CallLogRowStatus.")
        if self.row_status == CallLogRowStatus.REJECTED:
            raise ValueError(
                "AndroidCallLogRecord cannot have row_status=REJECTED; use CallLogRowRejection."
            )
        if not isinstance(self.provenance, CallLogProvenance):
            raise TypeError("provenance must be a CallLogProvenance.")
        if not isinstance(self.occurrence_timestamp, TimestampRecord):
            raise TypeError("occurrence_timestamp must be a TimestampRecord.")
        if self.last_modified_timestamp is not None and not isinstance(
            self.last_modified_timestamp, TimestampRecord
        ):
            raise TypeError("last_modified_timestamp must be a TimestampRecord or None.")
        if not isinstance(self.duration, CallLogDurationValue):
            raise TypeError("duration must be a CallLogDurationValue.")
        if self.occurrence_timestamp.source_artifact_id != self.provenance.source_artifact_id:
            raise ValueError("occurrence_timestamp.source_artifact_id must match provenance.")
        if (
            self.last_modified_timestamp is not None
            and self.last_modified_timestamp.source_artifact_id != self.provenance.source_artifact_id
        ):
            raise ValueError("last_modified_timestamp.source_artifact_id must match provenance.")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(
            self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns)
        )
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))

    def to_timeline_entries(self) -> tuple[TimelineEntry, ...]:
        """Materialize WP4.1 ``TimelineEntry`` objects without sensitive row fields."""
        base_attrs: dict[str, Any] = {
            "parser_name": self.provenance.parser_name,
            "parser_version": self.provenance.parser_version,
            "view_kind": self.provenance.evidence_view_kind,
            "table_name": self.provenance.table_name,
            "call_id": self.call_id,
            "raw_type": self.raw_type,
            "type_label": self.type_label,
            "raw_presentation": self.raw_presentation,
            "presentation_label": self.presentation_label,
            "duration_seconds": self.duration.seconds,
            "duration_status": self.duration.status,
        }
        occ_entry = TimelineEntry(
            timeline_entry_id=self.occurrence_timeline_entry_id,
            artifact_id=self.provenance.source_artifact_id,
            timestamp=self.occurrence_timestamp,
            storage_origin=self.provenance.storage_origin,
            record_locator=f"{self.provenance.row_locator}:date",
            user_id=self.provenance.user_id,
            attributes={
                **base_attrs,
                "timestamp_field": "date",
                "is_occurrence_timestamp": True,
            },
        )
        if (
            self.last_modified_timestamp is not None
            and self.last_modified_timeline_entry_id is not None
        ):
            mod_entry = TimelineEntry(
                timeline_entry_id=self.last_modified_timeline_entry_id,
                artifact_id=self.provenance.source_artifact_id,
                timestamp=self.last_modified_timestamp,
                storage_origin=self.provenance.storage_origin,
                record_locator=f"{self.provenance.row_locator}:last_modified",
                user_id=self.provenance.user_id,
                attributes={
                    **base_attrs,
                    "timestamp_field": "last_modified",
                    "is_occurrence_timestamp": False,
                },
            )
            return (occ_entry, mod_entry)
        return (occ_entry,)

    def to_event(self) -> Event:
        """Materialize a WP4.1 ``Event`` anchored to ``occurrence_timestamp`` (``date``).

        Sensitive fields (numbers, contact names, transcriptions, subjects,
        locations) are intentionally excluded from general-purpose attributes.
        """
        entries = self.to_timeline_entries()
        kind_suffix = self.type_label.lower() if self.type_label is not None else "unknown_type"
        return Event(
            event_id=self.event_id,
            event_kind=f"android.call_log.{kind_suffix}",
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
                "call_id": self.call_id,
                "raw_type": self.raw_type,
                "type_label": self.type_label,
                "raw_presentation": self.raw_presentation,
                "presentation_label": self.presentation_label,
                "duration_seconds": self.duration.seconds,
                "duration_status": self.duration.status,
                "row_locator": self.provenance.row_locator,
                "number_column_present": self.number_column_present,
                "duration_column_present": self.duration_column_present,
                "last_modified_column_present": self.last_modified_column_present,
            },
        )


@dataclass(frozen=True)
class CallLogParseResult:
    """Structured outcome of parsing an Android Call Log SQLite evidence view."""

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
    schema_summary: CallLogSchemaSummary | None
    rows_discovered: int
    rows_parsed: int
    rows_partially_parsed: int
    rows_rejected: int
    records: tuple[AndroidCallLogRecord, ...]
    rejections: tuple[CallLogRowRejection, ...]
    relationship_warnings: tuple[str, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def to_timeline_entries(self) -> tuple[TimelineEntry, ...]:
        """Materialize deterministic WP4.1 ``TimelineEntry`` objects for extracted rows."""
        entries: list[TimelineEntry] = []
        for rec in self.records:
            entries.extend(rec.to_timeline_entries())
        return tuple(entries)

    def to_events(self) -> tuple[Event, ...]:
        """Materialize deterministic WP4.1 ``Event`` objects for extracted rows."""
        return tuple(rec.to_event() for rec in self.records)


def _compute_schema_digest(
    columns: tuple[CallLogColumnSchema, ...],
    foreign_keys: tuple[CallLogForeignKeySchema, ...],
) -> str:
    col_payload = [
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
    fk_payload = [
        {
            "fk_id": fk.fk_id,
            "seq": fk.seq,
            "target_table": fk.target_table,
            "from_column": fk.from_column,
            "to_column": fk.to_column,
            "on_update": fk.on_update,
            "on_delete": fk.on_delete,
        }
        for fk in foreign_keys
    ]
    return hashlib.sha256(
        canonical_encode_value(
            {"table": "calls", "columns": col_payload, "foreign_keys": fk_payload}
        )
    ).hexdigest()


def inspect_call_log_schema(
    conn: sqlite3.Connection,
) -> tuple[tuple[str, ...], CallLogSchemaSummary | None, list[str], list[str]]:
    """Inspect ``sqlite_master``, ``PRAGMA table_info('calls')``, and declared FKs.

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
    discovered_tables = tuple(f"{str(row[0])}:{str(row[1])}" for row in master_rows)

    shadow_observed = any(
        str(row[1]).lower() == "calllog_shadow" for row in master_rows
    )
    if shadow_observed:
        warnings.append(
            "Observed 'calllog_shadow' schema object in database; WP4.3.3 does not "
            "automatically merge or interpret shadow/DE-storage records."
        )

    calls_tables = [
        str(row[1])
        for row in master_rows
        if str(row[0]) == "table" and str(row[1]) == "calls"
    ]
    calls_case_variants = [
        f"{row[0]}:{row[1]}"
        for row in master_rows
        if str(row[1]).lower() == "calls"
        and not (str(row[0]) == "table" and str(row[1]) == "calls")
    ]

    if not calls_tables:
        if calls_case_variants:
            errors.append(
                "Unsupported or ambiguous Call Log table layout: exact table 'calls' not found; "
                f"found variants {calls_case_variants}."
            )
        else:
            errors.append(
                "Required table 'calls' not found in database; discovered objects: "
                f"{list(discovered_tables)}."
            )
        return discovered_tables, None, warnings, errors

    if calls_case_variants:
        errors.append(
            "Ambiguous schema layout: found both 'calls' table and conflicting variants "
            f"{calls_case_variants}."
        )
        return discovered_tables, None, warnings, errors

    col_rows = conn.execute(f"PRAGMA table_info({_quote_sqlite_identifier('calls')})").fetchall()
    if not col_rows:
        errors.append("Table 'calls' returned zero columns from PRAGMA table_info.")
        return discovered_tables, None, warnings, errors

    parsed_cols: list[CallLogColumnSchema] = []
    seen_names: set[str] = set()
    for col in col_rows:
        col_name = str(col[1])
        if not col_name or col_name in seen_names:
            errors.append(f"Invalid or duplicate column name in 'calls' schema: {col_name!r}.")
            return discovered_tables, None, warnings, errors
        seen_names.add(col_name)
        parsed_cols.append(
            CallLogColumnSchema(
                cid=int(col[0]),
                name=col_name,
                declared_type=str(col[2] or ""),
                notnull=bool(col[3]),
                default_value=None if col[4] is None else str(col[4]),
                primary_key_index=int(col[5]),
            )
        )

    fk_rows = conn.execute(
        f"PRAGMA foreign_key_list({_quote_sqlite_identifier('calls')})"
    ).fetchall()
    declared_fks = tuple(
        sorted(
            (
                CallLogForeignKeySchema(
                    fk_id=int(fk[0]),
                    seq=int(fk[1]),
                    target_table=str(fk[2]),
                    from_column=str(fk[3]),
                    to_column=str(fk[4]) if fk[4] is not None else "",
                    on_update=str(fk[5]),
                    on_delete=str(fk[6]),
                )
                for fk in fk_rows
            ),
            key=lambda item: (item.fk_id, item.seq),
        )
    )

    columns_tuple = tuple(parsed_cols)
    present_names = tuple(c.name for c in columns_tuple)
    present_set = set(present_names)

    missing_required = tuple(c for c in REQUIRED_CALL_LOG_COLUMNS if c not in present_set)
    missing_important = tuple(c for c in IMPORTANT_CALL_LOG_COLUMNS if c not in present_set)
    all_optional = (*IMPORTANT_CALL_LOG_COLUMNS, *OPTIONAL_CALL_LOG_COLUMNS)
    present_optional = tuple(c for c in all_optional if c in present_set)
    missing_optional = tuple(c for c in all_optional if c not in present_set)
    unknown_cols = tuple(c for c in present_names if c not in _KNOWN_CALL_LOG_COLUMN_SET)

    if missing_required:
        errors.append(
            "Required column(s) missing from 'calls' table: " + ", ".join(missing_required)
        )
    if missing_important:
        warnings.append(
            "Important Call Log column(s) absent from 'calls' schema (represented explicitly as absent): "
            + ", ".join(missing_important)
        )
    missing_non_important_opt = tuple(
        c for c in OPTIONAL_CALL_LOG_COLUMNS if c not in present_set
    )
    if missing_non_important_opt:
        warnings.append(
            "Optional Call Log column(s) absent from 'calls' schema: "
            + ", ".join(missing_non_important_opt)
        )
    if unknown_cols:
        warnings.append(
            "Additional unknown Call Log column(s) preserved in raw representation without semantic interpretation: "
            + ", ".join(unknown_cols)
        )

    other_tables = [
        str(row[1])
        for row in master_rows
        if str(row[1]) != "calls" and str(row[1]).lower() != "calllog_shadow"
    ]
    if other_tables:
        warnings.append(
            "Additional schema object(s) present alongside 'calls' (not independently parsed in WP4.3.3): "
            + ", ".join(other_tables)
        )

    summary = CallLogSchemaSummary(
        table_name="calls",
        columns=columns_tuple,
        present_column_names=present_names,
        missing_required_columns=missing_required,
        missing_important_columns=missing_important,
        present_optional_columns=present_optional,
        missing_optional_columns=missing_optional,
        unknown_columns=unknown_cols,
        declared_foreign_keys=declared_fks,
        shadow_table_observed=shadow_observed,
        schema_digest=_compute_schema_digest(columns_tuple, declared_fks),
    )
    return discovered_tables, summary, warnings, errors


def _inspect_declared_foreign_key_orphans(
    conn: sqlite3.Connection,
    schema: CallLogSchemaSummary,
) -> list[str]:
    """Check only explicitly declared SQLite foreign keys for orphan references."""
    if not schema.declared_foreign_keys:
        return []

    rel_warnings: list[str] = []
    present_tables = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }
    calls_col_set = set(schema.present_column_names)

    for fk in schema.declared_foreign_keys:
        if fk.from_column not in calls_col_set:
            continue
        if fk.target_table not in present_tables:
            rel_warnings.append(
                f"Declared foreign key calls.{fk.from_column} -> {fk.target_table} "
                "references a table not present in sqlite_master."
            )
            continue

        target_cols = {
            str(r[1]): bool(r[5])
            for r in conn.execute(
                f"PRAGMA table_info({_quote_sqlite_identifier(fk.target_table)})"
            ).fetchall()
        }
        target_col = fk.to_column
        if not target_col:
            pk_cols = [name for name, is_pk in target_cols.items() if is_pk]
            if len(pk_cols) == 1:
                target_col = pk_cols[0]
        if not target_col or target_col not in target_cols:
            rel_warnings.append(
                f"Declared foreign key calls.{fk.from_column} -> {fk.target_table} "
                "could not resolve target column."
            )
            continue

        orphan_rows = conn.execute(
            f"SELECT c.{_quote_sqlite_identifier('_id')}, c.{_quote_sqlite_identifier(fk.from_column)} "
            f"FROM {_quote_sqlite_identifier('calls')} AS c "
            f"WHERE c.{_quote_sqlite_identifier(fk.from_column)} IS NOT NULL "
            f"AND NOT EXISTS ("
            f"SELECT 1 FROM {_quote_sqlite_identifier(fk.target_table)} AS t "
            f"WHERE t.{_quote_sqlite_identifier(target_col)} = c.{_quote_sqlite_identifier(fk.from_column)}"
            f") ORDER BY c.{_quote_sqlite_identifier('_id')} ASC"
        ).fetchall()
        for row_id, _ in orphan_rows:
            rel_warnings.append(
                f"[sqlite:calls:_id={row_id}] Orphan reference on declared foreign key "
                f"calls.{fk.from_column} -> {fk.target_table}.{target_col} (row preserved)."
            )

    return rel_warnings


def _validate_view_input(view: SqliteViewPreparation) -> None:
    if not isinstance(view, SqliteViewPreparation):
        raise TypeError(
            "parse_android_call_log_view requires a prepared WP4.2 SqliteViewPreparation, "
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
    """Verify optional ``EvidenceRegistry`` statuses and sidecar digests."""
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


def _parse_call_log_timestamp_field(
    *,
    raw_value: Any,
    raw_field_name: str,
    source_artifact_id: str,
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[TimestampRecord | None, list[str], list[str], bool]:
    """Parse an Android millisecond Unix epoch field using WP4.1 ``interpret_timestamp``.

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
        raw_field_name=f"calls.{raw_field_name}",
        source_artifact_id=source_artifact_id,
        unit=TimestampUnit.MILLISECONDS,
        epoch=TimestampEpoch.UNIX_1970,
        zero_policy=zero_policy,
        sub_microsecond_policy=sub_microsecond_policy,
    )

    if ts.status == TimestampInterpretationStatus.NULL:
        if raw_field_name == "date":
            warnings.append("calls.date is SQL NULL; normalized timestamp unavailable.")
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
                f"calls.{raw_field_name} has negative raw value {ts.raw_value!r} (pre-1970 UTC)."
            )

    return ts, warnings, errors, False


def _parse_duration_seconds(
    *,
    raw_value: Any,
    column_present: bool,
    row_locator: str,
    row_warnings: list[str],
    row_errors: list[str],
) -> CallLogDurationValue:
    """Represent ``calls.duration`` explicitly in seconds without timestamp conversion."""
    if not column_present:
        return CallLogDurationValue(
            raw_value=None,
            raw_field_name="calls.duration",
            unit=TimestampUnit.SECONDS,
            seconds=None,
            status="COLUMN_ABSENT",
            note="Column 'duration' is absent from table 'calls'.",
        )
    if raw_value is None:
        return CallLogDurationValue(
            raw_value=None,
            raw_field_name="calls.duration",
            unit=TimestampUnit.SECONDS,
            seconds=None,
            status="NULL",
        )
    if isinstance(raw_value, bool) or not isinstance(raw_value, int):
        row_errors.append(
            f"[{row_locator}] Column 'calls.duration' expected integer seconds or NULL, "
            f"got {type(raw_value).__name__}."
        )
        frozen = _freeze_raw_sqlite_value(raw_value)
        return CallLogDurationValue(
            raw_value=frozen,
            raw_field_name="calls.duration",
            unit=TimestampUnit.SECONDS,
            seconds=None,
            status="UNINTERPRETED",
            note=f"Non-integer duration value ({type(raw_value).__name__}).",
        )
    if raw_value < 0:
        row_warnings.append(
            f"[{row_locator}] calls.duration has negative raw value {raw_value}."
        )
        return CallLogDurationValue(
            raw_value=raw_value,
            raw_field_name="calls.duration",
            unit=TimestampUnit.SECONDS,
            seconds=None,
            status="NEGATIVE_DURATION",
            note="Negative duration in seconds preserved raw without conversion.",
        )
    if raw_value == 0:
        return CallLogDurationValue(
            raw_value=0,
            raw_field_name="calls.duration",
            unit=TimestampUnit.SECONDS,
            seconds=0,
            status="ZERO_DURATION",
        )
    if raw_value > _INT64_MAX:
        row_warnings.append(
            f"[{row_locator}] calls.duration exceeds signed 64-bit integer range ({raw_value})."
        )
    return CallLogDurationValue(
        raw_value=raw_value,
        raw_field_name="calls.duration",
        unit=TimestampUnit.SECONDS,
        seconds=raw_value,
        status="VALID_DURATION",
    )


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
        # Never leak raw values (e.g. phone numbers or transcriptions) in operational logs/errors.
        row_errors.append(
            f"Optional column '{col_name}' expected text or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _validate_optional_int_or_str(
    col_name: str, raw_val: Any, row_errors: list[str]
) -> int | str | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, bool) or not isinstance(raw_val, (int, str)):
        row_errors.append(
            f"Optional column '{col_name}' expected integer, text, or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _build_call_log_row(
    *,
    row_index: int,
    raw_row_map: Mapping[str, Any],
    schema: CallLogSchemaSummary,
    provenance_template: dict[str, Any],
    seen_ids: set[int],
    date_zero_policy: ZeroTimestampPolicy,
    last_modified_zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[AndroidCallLogRecord | None, CallLogRowRejection | None]:
    raw_id = raw_row_map["_id"]
    fallback_locator = f"sqlite:calls:row_index={row_index}"
    source_artifact_id = provenance_template["source_artifact_id"]

    if isinstance(raw_id, bool) or not isinstance(raw_id, int):
        raw_pk_repr = None if raw_id is None else f"<{type(raw_id).__name__}>"
        return None, CallLogRowRejection(
            row_locator=fallback_locator,
            row_index=row_index,
            raw_primary_key_repr=raw_pk_repr,
            error=f"Invalid or missing primary key '_id': expected int, got {type(raw_id).__name__}.",
            source_artifact_id=source_artifact_id,
        )

    if raw_id in seen_ids:
        return None, CallLogRowRejection(
            row_locator=f"sqlite:calls:_id={raw_id}:row_index={row_index}",
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error=f"Duplicate '_id' primary key value {raw_id} in table 'calls'.",
            source_artifact_id=source_artifact_id,
        )
    seen_ids.add(raw_id)
    row_locator = f"sqlite:calls:_id={raw_id}"

    raw_type = raw_row_map["type"]
    if isinstance(raw_type, bool) or not isinstance(raw_type, int):
        return None, CallLogRowRejection(
            row_locator=row_locator,
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error=f"Invalid or NULL required column 'type': expected int, got {type(raw_type).__name__}.",
            source_artifact_id=source_artifact_id,
        )

    row_warnings: list[str] = []
    row_errors: list[str] = []

    if raw_type in ANDROID_CALL_TYPE_LABELS:
        type_label: str | None = ANDROID_CALL_TYPE_LABELS[raw_type]
    else:
        type_label = None
        row_warnings.append(
            f"[{row_locator}] Unknown Android call type integer preserved verbatim: type={raw_type}."
        )

    # Parse occurrence timestamp ('date')
    occ_ts, occ_warn, occ_err, occ_unsupported = _parse_call_log_timestamp_field(
        raw_value=raw_row_map["date"],
        raw_field_name="date",
        source_artifact_id=source_artifact_id,
        zero_policy=date_zero_policy,
        sub_microsecond_policy=sub_microsecond_policy,
    )
    row_warnings.extend(occ_warn)
    row_errors.extend(occ_err)
    if occ_unsupported or occ_ts is None:
        return None, CallLogRowRejection(
            row_locator=row_locator,
            row_index=row_index,
            raw_primary_key_repr=str(raw_id),
            error="; ".join(occ_err) if occ_err else "Unsupported 'date' value.",
            source_artifact_id=source_artifact_id,
        )

    # Parse optional 'last_modified' independently (never combined with or treated as 'date')
    last_modified_present = "last_modified" in raw_row_map
    last_modified_ts: TimestampRecord | None = None
    if last_modified_present:
        last_modified_ts, mod_warn, mod_err, _ = _parse_call_log_timestamp_field(
            raw_value=raw_row_map["last_modified"],
            raw_field_name="last_modified",
            source_artifact_id=source_artifact_id,
            zero_policy=last_modified_zero_policy,
            sub_microsecond_policy=sub_microsecond_policy,
        )
        row_warnings.extend(mod_warn)
        row_errors.extend(mod_err)

    # Parse duration in seconds (never passed through epoch timestamp conversion)
    duration_present = "duration" in raw_row_map
    duration_val = _parse_duration_seconds(
        raw_value=raw_row_map.get("duration"),
        column_present=duration_present,
        row_locator=row_locator,
        row_warnings=row_warnings,
        row_errors=row_errors,
    )

    # Parse presentation conservatively
    raw_presentation: int | None = None
    presentation_label: str | None = None
    if "presentation" in raw_row_map:
        raw_pres_val = raw_row_map["presentation"]
        raw_presentation = _validate_optional_int("presentation", raw_pres_val, row_errors)
        if raw_presentation is not None:
            if raw_presentation in ANDROID_CALL_PRESENTATION_LABELS:
                presentation_label = ANDROID_CALL_PRESENTATION_LABELS[raw_presentation]
            else:
                row_warnings.append(
                    f"[{row_locator}] Unknown Android call presentation integer preserved verbatim: "
                    f"presentation={raw_presentation}."
                )

    number_present = "number" in raw_row_map
    parsed_optionals: dict[str, Any] = {}
    for col_name in (*IMPORTANT_CALL_LOG_COLUMNS, *OPTIONAL_CALL_LOG_COLUMNS):
        if col_name in ("duration", "last_modified", "presentation") or col_name not in raw_row_map:
            continue
        raw_val = raw_row_map[col_name]
        if col_name in _INT_OPTIONAL_COLUMNS:
            parsed_optionals[col_name] = _validate_optional_int(col_name, raw_val, row_errors)
        elif col_name in _STR_OPTIONAL_COLUMNS:
            parsed_optionals[col_name] = _validate_optional_str(col_name, raw_val, row_errors)
        elif col_name in _INT_OR_STR_OPTIONAL_COLUMNS:
            parsed_optionals[col_name] = _validate_optional_int_or_str(
                col_name, raw_val, row_errors
            )

    raw_columns_pairs = _normalize_raw_pairs(raw_row_map.items())
    extra_pairs = _normalize_raw_pairs(
        (col, val) for col, val in raw_row_map.items() if col in schema.unknown_columns
    )

    provenance = CallLogProvenance(
        source_artifact_id=provenance_template["source_artifact_id"],
        source_db_sha256=provenance_template["source_db_sha256"],
        evidence_view_kind=provenance_template["evidence_view_kind"],
        view_main_db_path=provenance_template["view_main_db_path"],
        excludes_sidecars=provenance_template["excludes_sidecars"],
        source_wal_artifact_id=provenance_template["source_wal_artifact_id"],
        source_shm_artifact_id=provenance_template["source_shm_artifact_id"],
        table_name="calls",
        row_primary_key=raw_id,
        row_locator=row_locator,
        parser_name=CALL_LOG_PARSER_NAME,
        parser_version=CALL_LOG_PARSER_VERSION,
        schema_digest=schema.schema_digest,
        storage_origin=provenance_template["storage_origin"],
        user_id=provenance_template["user_id"],
    )

    id_base = {
        "parser_name": CALL_LOG_PARSER_NAME,
        "parser_version": CALL_LOG_PARSER_VERSION,
        "source_artifact_id": provenance.source_artifact_id,
        "source_db_sha256": provenance.source_db_sha256,
        "evidence_view_kind": provenance.evidence_view_kind,
        "excludes_sidecars": provenance.excludes_sidecars,
        "source_wal_artifact_id": provenance.source_wal_artifact_id,
        "source_shm_artifact_id": provenance.source_shm_artifact_id,
        "table_name": "calls",
        "schema_digest": schema.schema_digest,
        "row_primary_key": raw_id,
        "row_locator": row_locator,
        "raw_columns": [[k, v] for k, v in raw_columns_pairs],
    }

    ev_id = make_event_id(id_base)
    occ_te_id = make_timeline_entry_id({**id_base, "timestamp_field": "date"})
    mod_te_id = (
        make_timeline_entry_id({**id_base, "timestamp_field": "last_modified"})
        if last_modified_ts is not None
        else None
    )

    row_status = CallLogRowStatus.PARTIALLY_PARSED if row_errors else CallLogRowStatus.PARSED
    record = AndroidCallLogRecord(
        event_id=ev_id,
        occurrence_timeline_entry_id=occ_te_id,
        last_modified_timeline_entry_id=mod_te_id,
        row_status=row_status,
        provenance=provenance,
        call_id=raw_id,
        raw_type=raw_type,
        type_label=type_label,
        occurrence_timestamp=occ_ts,
        last_modified_timestamp=last_modified_ts,
        duration=duration_val,
        number_column_present=number_present,
        duration_column_present=duration_present,
        last_modified_column_present=last_modified_present,
        number=parsed_optionals.get("number"),
        raw_presentation=raw_presentation,
        presentation_label=presentation_label,
        subscription_id=parsed_optionals.get("subscription_id"),
        phone_account_component_name=parsed_optionals.get("phone_account_component_name"),
        phone_account_id=parsed_optionals.get("phone_account_id"),
        features=parsed_optionals.get("features"),
        geocoded_location=parsed_optionals.get("geocoded_location"),
        countryiso=parsed_optionals.get("countryiso"),
        name=parsed_optionals.get("name"),
        numbertype=parsed_optionals.get("numbertype"),
        numberlabel=parsed_optionals.get("numberlabel"),
        new=parsed_optionals.get("new"),
        is_read=parsed_optionals.get("is_read"),
        is_voicemail=parsed_optionals.get("is_voicemail"),
        via_number=parsed_optionals.get("via_number"),
        transcription=parsed_optionals.get("transcription"),
        block_reason=parsed_optionals.get("block_reason"),
        call_screening_app_name=parsed_optionals.get("call_screening_app_name"),
        call_screening_component_name=parsed_optionals.get("call_screening_component_name"),
        post_dial_digits=parsed_optionals.get("post_dial_digits"),
        add_for_all_users=parsed_optionals.get("add_for_all_users"),
        missed_reason=parsed_optionals.get("missed_reason"),
        priority=parsed_optionals.get("priority"),
        subject=parsed_optionals.get("subject"),
        composer_photo_uri=parsed_optionals.get("composer_photo_uri"),
        location=parsed_optionals.get("location"),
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
    schema_summary: CallLogSchemaSummary | None = None,
    relationship_warnings: Sequence[str] = (),
    user_id: int | None = None,
) -> CallLogParseResult:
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
        operation_type="parse_android_call_log",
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
            "parser_name": CALL_LOG_PARSER_NAME,
            "parser_version": CALL_LOG_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "calls",
            "user_id": user_id,
            "rows_discovered": 0,
            "rows_parsed": 0,
            "rows_partially_parsed": 0,
            "rows_rejected": 0,
        },
    )
    return CallLogParseResult(
        outcome=outcome,
        parser_name=CALL_LOG_PARSER_NAME,
        parser_version=CALL_LOG_PARSER_VERSION,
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
        relationship_warnings=tuple(relationship_warnings),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def parse_android_call_log_view(
    view: SqliteViewPreparation,
    *,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    date_zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    last_modified_zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    sub_microsecond_policy: SubMicrosecondPolicy = SubMicrosecondPolicy.REJECT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> CallLogParseResult:
    """Parse Android Call Log (``calls`` table) from a verified WP4.2 SQLite view.

    Args:
        view: Prepared WP4.2 ``SqliteViewPreparation`` (``main_baseline`` or ``wal_aware``).
            Raw filesystem paths are rejected; the view is copied into a disposable
            temporary directory and opened strictly read-only without ``immutable=1``.
        registry: Optional ``EvidenceRegistry`` for Artifact integrity cross-checking.
        user_id: Optional non-negative Android user profile ID if known externally.
        date_zero_policy: Explicit WP4.1 ``ZeroTimestampPolicy`` for ``calls.date``.
        last_modified_zero_policy: Explicit WP4.1 ``ZeroTimestampPolicy`` for ``calls.last_modified``.
        sub_microsecond_policy: Explicit WP4.1 ``SubMicrosecondPolicy``.
        chunk_size: Bounded SHA-256 read chunk size.
    """
    _validate_view_input(view)
    if not isinstance(date_zero_policy, ZeroTimestampPolicy):
        raise TypeError("date_zero_policy must be a ZeroTimestampPolicy.")
    if not isinstance(last_modified_zero_policy, ZeroTimestampPolicy):
        raise TypeError("last_modified_zero_policy must be a ZeroTimestampPolicy.")
    if not isinstance(sub_microsecond_policy, SubMicrosecondPolicy):
        raise TypeError("sub_microsecond_policy must be a SubMicrosecondPolicy.")
    if user_id is not None and (
        isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 0
    ):
        raise ValueError("user_id must be a non-negative integer or None.")

    started_utc = datetime.now(timezone.utc)
    errors: list[str] = []
    warnings: list[str] = []
    relationship_warnings: list[str] = []
    limitations: list[str] = list(view.limitations)
    limitations.extend(
        [
            "Android Call Log schemas, call type codes, and presentation codes vary across Android OS releases and OEM customizations; parsed output reflects observed columns only.",
            "calls.duration is stored in seconds (not an epoch timestamp) and does not prove human conversation, audibility, answering, or foreground dialler activity.",
            "calls.last_modified is preserved independently of calls.date, has version/OEM-dependent semantics, and is not the call occurrence timestamp.",
            "Call Log records do not independently establish human initiation, caller identity, physical interaction, or absence of unlogged calls.",
            "Device-encrypted calllog_shadow and DE-to-CE migration behaviour are not reconstructed in WP4.3.3; absence of shadow data does not imply migration or deletion.",
            "Device clock correction and cross-source correlation are deferred and not applied during WP4.3.3 parsing.",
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

    # 2. Verify view main DB integrity & stability prior to disposable staging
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

    # Verify sidecars when view is WAL-aware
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

    if view.excludes_sidecars or view.wal_path is None:
        row_storage_origin = StorageOrigin.SQLITE_MAIN
    else:
        row_storage_origin = StorageOrigin.UNKNOWN
        limitations.append(
            "WAL-aware read-only SQLite query merges main pages and committed WAL frames "
            "without per-row frame origin attribution in WP4.3.3; row StorageOrigin is UNKNOWN."
        )

    database_list: list[tuple[int, str, str]] = []
    journal_mode: str | None = None
    discovered_tables: tuple[str, ...] = ()
    schema_summary: CallLogSchemaSummary | None = None
    records: list[AndroidCallLogRecord] = []
    rejections: list[CallLogRowRejection] = []
    rows_discovered = 0
    uri_used = ""

    # 3. Copy verified view into disposable directory so preserved view files are never touched
    with tempfile.TemporaryDirectory(prefix="chrono_call_log_parse_") as disp_dir:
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

            discovered_tables, schema_summary, schema_warnings, schema_errors = (
                inspect_call_log_schema(conn)
            )
            warnings.extend(schema_warnings)
            errors.extend(schema_errors)

            if schema_summary is not None and not schema_summary.missing_required_columns:
                relationship_warnings.extend(
                    _inspect_declared_foreign_key_orphans(conn, schema_summary)
                )
                col_select = ", ".join(
                    _quote_sqlite_identifier(col_name)
                    for col_name in schema_summary.present_column_names
                )
                cursor = conn.execute(
                    f"SELECT {col_select} FROM {_quote_sqlite_identifier('calls')} "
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
                    rec, rej = _build_call_log_row(
                        row_index=idx,
                        raw_row_map=row_map,
                        schema=schema_summary,
                        provenance_template=provenance_template,
                        seen_ids=seen_ids,
                        date_zero_policy=date_zero_policy,
                        last_modified_zero_policy=last_modified_zero_policy,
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

    # 4. Post-parse stability check on prepared view files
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

    records.sort(key=lambda r: r.call_id)
    rows_parsed = sum(1 for r in records if r.row_status == CallLogRowStatus.PARSED)
    rows_partially_parsed = sum(
        1 for r in records if r.row_status == CallLogRowStatus.PARTIALLY_PARSED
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
        operation_type="parse_android_call_log",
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
            "parser_name": CALL_LOG_PARSER_NAME,
            "parser_version": CALL_LOG_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "calls",
            "schema_digest": schema_summary.schema_digest if schema_summary is not None else None,
            "discovered_tables": list(discovered_tables),
            "user_id": user_id,
            "rows_discovered": rows_discovered,
            "rows_parsed": rows_parsed,
            "rows_partially_parsed": rows_partially_parsed,
            "rows_rejected": rows_rejected,
            "warnings_count": len(warnings),
            "relationship_warnings_count": len(relationship_warnings),
            "storage_origin": row_storage_origin.value,
        },
    )

    return CallLogParseResult(
        outcome=outcome,
        parser_name=CALL_LOG_PARSER_NAME,
        parser_version=CALL_LOG_PARSER_VERSION,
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
        relationship_warnings=tuple(relationship_warnings),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "ANDROID_CALL_PRESENTATION_LABELS",
    "ANDROID_CALL_TYPE_LABELS",
    "AndroidCallLogRecord",
    "CALL_LOG_PARSER_NAME",
    "CALL_LOG_PARSER_VERSION",
    "CallLogColumnSchema",
    "CallLogDurationValue",
    "CallLogForeignKeySchema",
    "CallLogParseResult",
    "CallLogProvenance",
    "CallLogRowRejection",
    "CallLogRowStatus",
    "CallLogSchemaSummary",
    "IMPORTANT_CALL_LOG_COLUMNS",
    "OPTIONAL_CALL_LOG_COLUMNS",
    "REQUIRED_CALL_LOG_COLUMNS",
    "inspect_call_log_schema",
    "parse_android_call_log_view",
]
