"""Read-only Android Notification SQLiteLog (``notification_log.db``) parser.

Operates strictly on verified WP4.2 ``SqliteViewPreparation`` instances and
copies prepared files into a disposable temporary directory prior to read-only
SQLite inspection (``?mode=ro``, ``uri=True``, never ``immutable=1``).

Forensic Schema Gate:
    Available project research establishes the conventional database name
    (``notification_log.db``), conventional table name (``log``), and inspected
    AOSP event integer mapping (``1: POST``, ``2: CLICK``, ``3: REMOVE``,
    ``4: DISMISS``), but does **not** include validated mandatory column names or
    validated timestamp unit/epoch specifications for ``log``. Accordingly, this
    parser performs dynamic read-only schema inspection and lossless raw row
    preservation while marking column/timestamp semantic interpretation as
    ``UNVERIFIED`` rather than guessing column names or timestamp semantics.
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
    TimestampEpoch,
    TimestampInterpretationStatus,
    TimestampUnit,
)
from chronoforensics.contracts.identifiers import (
    canonical_encode_value,
    event_id as make_event_id,
    validate_identifier,
)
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

NOTIFICATION_LOG_PARSER_NAME = "android_notification_sqlite_log"
NOTIFICATION_LOG_PARSER_VERSION = "0.1.0"

# Inspected AOSP NotificationUsageStats.SQLiteLog event integer values.
# Version- and implementation-specific; never assumed universal across OEMs/versions.
INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS: dict[int, str] = {
    1: "POST",
    2: "CLICK",
    3: "REMOVE",
    4: "DISMISS",
}


class NotificationLogSchemaStatus(str, Enum):
    """Schema validation state for ``notification_log.db`` ``log`` inspection."""

    VALID_LAYOUT_UNVERIFIED_SEMANTICS = "VALID_LAYOUT_UNVERIFIED_SEMANTICS"
    EMPTY_TABLE_UNVERIFIED_SEMANTICS = "EMPTY_TABLE_UNVERIFIED_SEMANTICS"
    INCOMPATIBLE_OR_MISSING = "INCOMPATIBLE_OR_MISSING"


class NotificationLogRowStatus(str, Enum):
    """Per-row extraction outcome for ``log`` rows."""

    RAW_PRESERVED_UNVERIFIED_SEMANTICS = "RAW_PRESERVED_UNVERIFIED_SEMANTICS"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class NotificationLogColumnSchema:
    """Single column definition retrieved from ``PRAGMA table_info("log")``."""

    cid: int
    name: str
    declared_type: str
    notnull: bool
    default_value: str | None
    primary_key_index: int


@dataclass(frozen=True)
class NotificationLogForeignKeySchema:
    """Declared SQLite foreign-key relationship from ``PRAGMA foreign_key_list("log")``."""

    fk_id: int
    seq: int
    target_table: str
    from_column: str
    to_column: str
    on_update: str
    on_delete: str


@dataclass(frozen=True)
class NotificationLogSchemaSummary:
    """Dynamic schema inspection summary for the Android ``log`` table."""

    table_name: str
    columns: tuple[NotificationLogColumnSchema, ...]
    present_column_names: tuple[str, ...]
    primary_key_columns: tuple[str, ...]
    declared_foreign_keys: tuple[NotificationLogForeignKeySchema, ...]
    schema_digest: str
    validated_column_mapping_available: bool = False
    validated_timestamp_semantics_available: bool = False


@dataclass(frozen=True)
class NotificationLogEventDecode:
    """Result of decoding an inspected AOSP Notification SQLiteLog event integer."""

    raw_value: int
    decoded_label: str | None
    is_known_inspected_aosp_value: bool
    limitation_note: str


@dataclass(frozen=True)
class NotificationLogProvenance:
    """Row-level evidentiary provenance tracing back to source artifact and view."""

    source_artifact_id: str
    source_db_sha256: str
    evidence_view_kind: str
    excludes_sidecars: bool
    source_wal_artifact_id: str | None
    source_shm_artifact_id: str | None
    table_name: str
    row_primary_key: Any
    row_locator: str
    parser_name: str
    parser_version: str
    schema_digest: str
    storage_origin: StorageOrigin
    integrity_status: EvidenceIntegrityStatus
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
        if self.table_name != "log":
            raise ValueError(f"table_name must be 'log', got {self.table_name!r}")
        if not isinstance(self.row_locator, str) or not self.row_locator.strip():
            raise ValueError("row_locator must be a non-empty string.")
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        if not isinstance(self.integrity_status, EvidenceIntegrityStatus):
            raise TypeError("integrity_status must be an EvidenceIntegrityStatus.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class NotificationLogRowRejection:
    """Explicit record for a row rejected due to primary-key or scalar corruption."""

    row_locator: str
    row_index: int
    raw_primary_key_repr: str | None
    error: str
    source_artifact_id: str


def _quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _freeze_raw_sqlite_value(value: Any) -> Any:
    """Freeze raw scalar values returned by sqlite3 without modifying content."""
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


def decode_inspected_notification_log_event(raw_value: Any) -> NotificationLogEventDecode:
    """Decode an integer against the inspected AOSP Notification SQLiteLog mapping.

    This helper preserves unknown integers with ``decoded_label=None`` and does
    not treat the inspected AOSP values as universal across all Android/OEM builds.
    """
    if isinstance(raw_value, bool) or not isinstance(raw_value, int):
        raise TypeError(
            f"Notification SQLiteLog event code must be an integer, got {type(raw_value).__name__}."
        )
    if raw_value in INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS:
        return NotificationLogEventDecode(
            raw_value=raw_value,
            decoded_label=INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS[raw_value],
            is_known_inspected_aosp_value=True,
            limitation_note=(
                "Inspected AOSP Notification SQLiteLog mapping only; does not establish "
                "human visibility, inline action execution, or universal OEM semantics."
            ),
        )
    return NotificationLogEventDecode(
        raw_value=raw_value,
        decoded_label=None,
        is_known_inspected_aosp_value=False,
        limitation_note=(
            f"Unknown Notification SQLiteLog event integer {raw_value} preserved without "
            "inventing a category label."
        ),
    )


@dataclass(frozen=True)
class AndroidNotificationLogRecord:
    """Read-only raw-preserving record from Android Notification SQLiteLog ``log``.

    Because validated column mappings and timestamp unit/epoch rules are absent
    from available WP2 documentation, semantic timestamp/event fields remain
    explicitly unverified while all raw columns and provenance are preserved.
    """

    record_id: str
    row_status: NotificationLogRowStatus
    provenance: NotificationLogProvenance
    sqlite_rowid: int | None
    raw_columns: tuple[tuple[str, Any], ...]
    semantic_interpretation_status: str = "UNVERIFIED_SCHEMA_MAPPING"
    timestamp_interpretation_status: TimestampInterpretationStatus = (
        TimestampInterpretationStatus.UNINTERPRETED
    )
    timestamp_unit: TimestampUnit = TimestampUnit.UNKNOWN
    timestamp_epoch: TimestampEpoch = TimestampEpoch.UNKNOWN
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.record_id, expected_prefix="ev_")
        if not isinstance(self.row_status, NotificationLogRowStatus):
            raise TypeError("row_status must be a NotificationLogRowStatus.")
        if self.row_status == NotificationLogRowStatus.REJECTED:
            raise ValueError(
                "AndroidNotificationLogRecord cannot have row_status=REJECTED; use NotificationLogRowRejection."
            )
        if not isinstance(self.provenance, NotificationLogProvenance):
            raise TypeError("provenance must be a NotificationLogProvenance.")
        if not isinstance(
            self.timestamp_interpretation_status, TimestampInterpretationStatus
        ):
            raise TypeError(
                "timestamp_interpretation_status must be a TimestampInterpretationStatus."
            )
        if not isinstance(self.timestamp_unit, TimestampUnit):
            raise TypeError("timestamp_unit must be a TimestampUnit.")
        if not isinstance(self.timestamp_epoch, TimestampEpoch):
            raise TypeError("timestamp_epoch must be a TimestampEpoch.")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class NotificationLogParseResult:
    """Structured outcome of inspecting/parsing an Android Notification SQLiteLog view."""

    outcome: OperationOutcome
    schema_status: NotificationLogSchemaStatus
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
    schema_summary: NotificationLogSchemaSummary | None
    rows_discovered: int
    rows_preserved: int
    rows_rejected: int
    records: tuple[AndroidNotificationLogRecord, ...]
    rejections: tuple[NotificationLogRowRejection, ...]
    relationship_warnings: tuple[str, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord


def _compute_schema_digest(
    columns: tuple[NotificationLogColumnSchema, ...],
    foreign_keys: tuple[NotificationLogForeignKeySchema, ...],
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
            {"table": "log", "columns": col_payload, "foreign_keys": fk_payload}
        )
    ).hexdigest()


def inspect_notification_log_schema(
    conn: sqlite3.Connection,
) -> tuple[
    tuple[str, ...], NotificationLogSchemaSummary | None, list[str], list[str]
]:
    """Dynamically inspect ``sqlite_master``, ``PRAGMA table_info('log')``, and FKs."""
    warnings: list[str] = []
    errors: list[str] = []

    master_rows = conn.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name"
    ).fetchall()
    discovered_tables = tuple(f"{str(row[0])}:{str(row[1])}" for row in master_rows)

    log_tables = [
        str(row[1])
        for row in master_rows
        if str(row[0]) == "table" and str(row[1]) == "log"
    ]
    log_variants = [
        f"{row[0]}:{row[1]}"
        for row in master_rows
        if str(row[1]).lower() == "log"
        and not (str(row[0]) == "table" and str(row[1]) == "log")
    ]

    if not log_tables:
        if log_variants:
            errors.append(
                "Unsupported or ambiguous Notification SQLiteLog layout: exact table 'log' "
                f"not found; found variants {log_variants}."
            )
        else:
            errors.append(
                "Required table 'log' not found in Notification SQLiteLog database; "
                f"discovered objects: {list(discovered_tables)}."
            )
        return discovered_tables, None, warnings, errors

    if log_variants:
        errors.append(
            "Ambiguous schema layout: found both 'log' table and conflicting variants "
            f"{log_variants}."
        )
        return discovered_tables, None, warnings, errors

    col_rows = conn.execute(
        f"PRAGMA table_info({_quote_sqlite_identifier('log')})"
    ).fetchall()
    if not col_rows:
        errors.append("Table 'log' returned zero columns from PRAGMA table_info.")
        return discovered_tables, None, warnings, errors

    parsed_cols: list[NotificationLogColumnSchema] = []
    seen_names: set[str] = set()
    for col in col_rows:
        col_name = str(col[1])
        if not col_name or col_name in seen_names:
            errors.append(f"Invalid or duplicate column name in 'log' schema: {col_name!r}.")
            return discovered_tables, None, warnings, errors
        seen_names.add(col_name)
        parsed_cols.append(
            NotificationLogColumnSchema(
                cid=int(col[0]),
                name=col_name,
                declared_type=str(col[2] or ""),
                notnull=bool(col[3]),
                default_value=None if col[4] is None else str(col[4]),
                primary_key_index=int(col[5]),
            )
        )

    fk_rows = conn.execute(
        f"PRAGMA foreign_key_list({_quote_sqlite_identifier('log')})"
    ).fetchall()
    declared_fks = tuple(
        sorted(
            (
                NotificationLogForeignKeySchema(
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
    pk_cols = tuple(
        c.name
        for c in sorted(
            (c for c in columns_tuple if c.primary_key_index > 0),
            key=lambda c: c.primary_key_index,
        )
    )

    warnings.append(
        "Validated WP2 column mapping and timestamp unit/epoch rules for Notification "
        "SQLiteLog 'log' are unavailable in repository research; raw columns are preserved "
        "without guessing mandatory column names or semantic decoding."
    )

    other_tables = [str(row[1]) for row in master_rows if str(row[1]) != "log"]
    if other_tables:
        warnings.append(
            "Additional schema object(s) present alongside 'log' (not independently parsed): "
            + ", ".join(other_tables)
        )

    summary = NotificationLogSchemaSummary(
        table_name="log",
        columns=columns_tuple,
        present_column_names=present_names,
        primary_key_columns=pk_cols,
        declared_foreign_keys=declared_fks,
        schema_digest=_compute_schema_digest(columns_tuple, declared_fks),
        validated_column_mapping_available=False,
        validated_timestamp_semantics_available=False,
    )
    return discovered_tables, summary, warnings, errors


def _inspect_declared_fk_orphans(
    conn: sqlite3.Connection,
    schema: NotificationLogSchemaSummary,
) -> list[str]:
    if not schema.declared_foreign_keys:
        return []
    rel_warnings: list[str] = []
    present_tables = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }
    col_set = set(schema.present_column_names)
    for fk in schema.declared_foreign_keys:
        if fk.from_column not in col_set:
            continue
        if fk.target_table not in present_tables:
            rel_warnings.append(
                f"Declared foreign key log.{fk.from_column} -> {fk.target_table} "
                "references an absent table."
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
            pks = [n for n, is_pk in target_cols.items() if is_pk]
            if len(pks) == 1:
                target_col = pks[0]
        if not target_col or target_col not in target_cols:
            rel_warnings.append(
                f"Declared foreign key log.{fk.from_column} -> {fk.target_table} "
                "could not resolve target column."
            )
            continue
        orphans = conn.execute(
            f"SELECT rowid FROM {_quote_sqlite_identifier('log')} AS l "
            f"WHERE l.{_quote_sqlite_identifier(fk.from_column)} IS NOT NULL "
            f"AND NOT EXISTS ("
            f"SELECT 1 FROM {_quote_sqlite_identifier(fk.target_table)} AS t "
            f"WHERE t.{_quote_sqlite_identifier(target_col)} = l.{_quote_sqlite_identifier(fk.from_column)}"
            f") ORDER BY rowid ASC"
        ).fetchall()
        for (rowid_val,) in orphans:
            rel_warnings.append(
                f"[sqlite:log:rowid={rowid_val}] Orphan reference on declared foreign key "
                f"log.{fk.from_column} -> {fk.target_table}.{target_col} (row preserved)."
            )
    return rel_warnings


def _validate_view_input(view: SqliteViewPreparation) -> None:
    if not isinstance(view, SqliteViewPreparation):
        raise TypeError(
            "parse_android_notification_log_view requires a prepared WP4.2 SqliteViewPreparation, "
            f"not {type(view).__name__}. Do not open raw evidence paths directly."
        )
    validate_identifier(view.source_main_artifact_id, expected_prefix="art_")
    validate_sha256_digest(view.source_main_sha256, field_name="source_main_sha256")
    if view.view_kind not in ("main_baseline", "wal_aware"):
        raise ValueError(f"Unsupported SqliteViewPreparation.view_kind: {view.view_kind!r}")
    if view.view_kind == "main_baseline" and not view.excludes_sidecars:
        raise ValueError("main_baseline view must have excludes_sidecars=True.")
    if view.view_kind == "wal_aware" and view.excludes_sidecars:
        raise ValueError("wal_aware view must have excludes_sidecars=False.")


def _check_registry_status(
    view: SqliteViewPreparation,
    registry: EvidenceRegistry | None,
) -> tuple[EvidenceIntegrityStatus | None, str | None, str | None, str | None]:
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


def _fail_result(
    *,
    outcome: OperationOutcome,
    schema_status: NotificationLogSchemaStatus,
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
    schema_summary: NotificationLogSchemaSummary | None = None,
    user_id: int | None = None,
) -> NotificationLogParseResult:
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
        operation_type="parse_android_notification_log",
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
            "parser_name": NOTIFICATION_LOG_PARSER_NAME,
            "parser_version": NOTIFICATION_LOG_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "log",
            "schema_status": schema_status.value,
            "user_id": user_id,
            "rows_discovered": 0,
            "rows_preserved": 0,
            "rows_rejected": 0,
        },
    )
    return NotificationLogParseResult(
        outcome=outcome,
        schema_status=schema_status,
        parser_name=NOTIFICATION_LOG_PARSER_NAME,
        parser_version=NOTIFICATION_LOG_PARSER_VERSION,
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
        rows_preserved=0,
        rows_rejected=0,
        records=(),
        rejections=(),
        relationship_warnings=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def parse_android_notification_log_view(
    view: SqliteViewPreparation,
    *,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> NotificationLogParseResult:
    """Inspect and preserve raw rows from Android ``notification_log.db`` (``log``).

    Because validated WP2 column names and timestamp unit/epoch definitions are
    not available in the repository research documentation, this function preserves
    all raw row values and provenance deterministically without guessing column
    semantics, and returns ``OperationOutcome.UNVERIFIED`` when the ``log`` table
    layout is valid unless an integrity/schema failure occurs.
    """
    _validate_view_input(view)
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
            "Validated WP2 column schema for notification_log.db ('log' table) is unavailable; no mandatory column names or timestamp units/epochs were assumed.",
            "Notification SQLiteLog POST (1), CLICK (2), REMOVE (3), and DISMISS (4) labels are inspected-AOSP-specific reference concepts and do not prove human viewing, inline action execution, or universal OEM semantics.",
            "Missing notification log records do not prove that a notification never existed.",
            "Device clock correction, user/profile inference, and cross-source merging with Notification History are not performed.",
        ]
    )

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
            schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
            integrity_status=reg_bad_status,
            view=view,
            started_utc=started_utc,
            errors=[reg_err or "Registry verification rejected evidence view."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )

    main_integrity = build_integrity_record(
        view.main_db_path,
        expected_digest=view.source_main_sha256,
        chunk_size=chunk_size,
    )
    if main_integrity.status == EvidenceIntegrityStatus.UNVERIFIED:
        return _fail_result(
            outcome=OperationOutcome.UNVERIFIED,
            schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
            schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
                        schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
                        schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
                        schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
                        schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
            "without per-row frame origin attribution; row StorageOrigin is UNKNOWN."
        )

    database_list: list[tuple[int, str, str]] = []
    journal_mode: str | None = None
    discovered_tables: tuple[str, ...] = ()
    schema_summary: NotificationLogSchemaSummary | None = None
    records: list[AndroidNotificationLogRecord] = []
    rejections: list[NotificationLogRowRejection] = []
    rows_discovered = 0
    uri_used = ""

    with tempfile.TemporaryDirectory(prefix="chrono_notif_log_") as disp_dir:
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
                schema_status=NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING,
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
                inspect_notification_log_schema(conn)
            )
            warnings.extend(schema_warnings)
            errors.extend(schema_errors)

            if schema_summary is not None:
                relationship_warnings.extend(
                    _inspect_declared_fk_orphans(conn, schema_summary)
                )
                has_rowid_col = "rowid" in schema_summary.present_column_names
                col_select = ", ".join(
                    _quote_sqlite_identifier(c) for c in schema_summary.present_column_names
                )
                if has_rowid_col:
                    order_clause = ", ".join(
                        f"{_quote_sqlite_identifier(c)} ASC"
                        for c in (
                            schema_summary.primary_key_columns
                            or schema_summary.present_column_names
                        )
                    )
                    query = (
                        f"SELECT NULL AS __chrono_rowid, {col_select} "
                        f"FROM {_quote_sqlite_identifier('log')} ORDER BY {order_clause}"
                    )
                else:
                    query = (
                        f"SELECT rowid AS __chrono_rowid, {col_select} "
                        f"FROM {_quote_sqlite_identifier('log')} ORDER BY rowid ASC"
                    )
                all_rows = conn.execute(query).fetchall()
                rows_discovered = len(all_rows)
                seen_pks: set[bytes] = set()

                for idx, row_vals in enumerate(all_rows):
                    rowid_val = row_vals[0]
                    raw_col_vals = row_vals[1:]
                    raw_map = dict(zip(schema_summary.present_column_names, raw_col_vals))
                    try:
                        raw_pairs = _normalize_raw_pairs(raw_map.items())
                    except ValueError as exc:
                        rejections.append(
                            NotificationLogRowRejection(
                                row_locator=f"sqlite:log:row_index={idx}",
                                row_index=idx,
                                raw_primary_key_repr=None,
                                error=f"Unsupported scalar value in row: {exc}",
                                source_artifact_id=view.source_main_artifact_id,
                            )
                        )
                        continue

                    if schema_summary.primary_key_columns:
                        pk_tuple = tuple(
                            dict(raw_pairs)[pk_col]
                            for pk_col in schema_summary.primary_key_columns
                        )
                        pk_key = pk_tuple[0] if len(pk_tuple) == 1 else pk_tuple
                        pk_canon = canonical_encode_value(pk_tuple)
                        row_locator = (
                            f"sqlite:log:pk_index={idx}"
                            if pk_key is None
                            else f"sqlite:log:rowid={rowid_val}"
                            if rowid_val is not None
                            else f"sqlite:log:row_index={idx}"
                        )
                        if any(val is None for val in pk_tuple):
                            rejections.append(
                                NotificationLogRowRejection(
                                    row_locator=row_locator,
                                    row_index=idx,
                                    raw_primary_key_repr="NULL",
                                    error="Declared primary key column contains SQL NULL.",
                                    source_artifact_id=view.source_main_artifact_id,
                                )
                            )
                            continue
                        if pk_canon in seen_pks:
                            rejections.append(
                                NotificationLogRowRejection(
                                    row_locator=f"{row_locator}:row_index={idx}",
                                    row_index=idx,
                                    raw_primary_key_repr="duplicate",
                                    error="Duplicate primary key observed in table 'log'.",
                                    source_artifact_id=view.source_main_artifact_id,
                                )
                            )
                            continue
                        seen_pks.add(pk_canon)
                    else:
                        pk_key = rowid_val
                        row_locator = (
                            f"sqlite:log:rowid={rowid_val}"
                            if rowid_val is not None
                            else f"sqlite:log:row_index={idx}"
                        )

                    provenance = NotificationLogProvenance(
                        source_artifact_id=view.source_main_artifact_id,
                        source_db_sha256=view.source_main_sha256,
                        evidence_view_kind=view.view_kind,
                        excludes_sidecars=view.excludes_sidecars,
                        source_wal_artifact_id=view.source_wal_artifact_id,
                        source_shm_artifact_id=view.source_shm_artifact_id,
                        table_name="log",
                        row_primary_key=pk_key,
                        row_locator=row_locator,
                        parser_name=NOTIFICATION_LOG_PARSER_NAME,
                        parser_version=NOTIFICATION_LOG_PARSER_VERSION,
                        schema_digest=schema_summary.schema_digest,
                        storage_origin=row_storage_origin,
                        integrity_status=main_integrity.status,
                        user_id=user_id,
                    )
                    rec_id = make_event_id(
                        {
                            "parser_name": NOTIFICATION_LOG_PARSER_NAME,
                            "parser_version": NOTIFICATION_LOG_PARSER_VERSION,
                            "source_artifact_id": provenance.source_artifact_id,
                            "source_db_sha256": provenance.source_db_sha256,
                            "evidence_view_kind": provenance.evidence_view_kind,
                            "excludes_sidecars": provenance.excludes_sidecars,
                            "source_wal_artifact_id": provenance.source_wal_artifact_id,
                            "source_shm_artifact_id": provenance.source_shm_artifact_id,
                            "table_name": "log",
                            "schema_digest": schema_summary.schema_digest,
                            "row_locator": row_locator,
                            "raw_columns": [[k, v] for k, v in raw_pairs],
                        }
                    )
                    records.append(
                        AndroidNotificationLogRecord(
                            record_id=rec_id,
                            row_status=NotificationLogRowStatus.RAW_PRESERVED_UNVERIFIED_SEMANTICS,
                            provenance=provenance,
                            sqlite_rowid=rowid_val if isinstance(rowid_val, int) else None,
                            raw_columns=raw_pairs,
                            warnings=(
                                "Raw row preserved without validated WP2 column or timestamp mapping.",
                            ),
                        )
                    )
        except sqlite3.Error as exc:
            errors.append(f"SQLite read-only inspection failed: {exc}")
        finally:
            if conn is not None:
                conn.close()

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
                    errors.append(f"Prepared view {role} file changed metadata during inspection.")
            except (OSError, PathSafetyError) as exc:
                view_stable = False
                errors.append(f"Prepared view {role} post-parse verification failed: {exc}")

    for rej in rejections:
        errors.append(f"[{rej.row_locator}] {rej.error}")

    final_integrity = main_integrity.status
    if not view_stable:
        final_integrity = EvidenceIntegrityStatus.UNVERIFIED
        schema_status = NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING
        outcome = OperationOutcome.UNVERIFIED
    elif schema_summary is None or (errors and not records and rows_discovered == 0):
        schema_status = NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING
        outcome = OperationOutcome.FAILED
    elif errors and not records and rows_discovered > 0:
        schema_status = NotificationLogSchemaStatus.INCOMPATIBLE_OR_MISSING
        outcome = OperationOutcome.FAILED
    elif rows_discovered == 0:
        schema_status = NotificationLogSchemaStatus.EMPTY_TABLE_UNVERIFIED_SEMANTICS
        outcome = OperationOutcome.UNVERIFIED
    else:
        schema_status = NotificationLogSchemaStatus.VALID_LAYOUT_UNVERIFIED_SEMANTICS
        outcome = OperationOutcome.UNVERIFIED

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
        operation_type="parse_android_notification_log",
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
            "parser_name": NOTIFICATION_LOG_PARSER_NAME,
            "parser_version": NOTIFICATION_LOG_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "table_name": "log",
            "schema_status": schema_status.value,
            "schema_digest": schema_summary.schema_digest if schema_summary is not None else None,
            "discovered_tables": list(discovered_tables),
            "user_id": user_id,
            "rows_discovered": rows_discovered,
            "rows_preserved": len(records),
            "rows_rejected": len(rejections),
            "warnings_count": len(warnings),
            "relationship_warnings_count": len(relationship_warnings),
            "storage_origin": row_storage_origin.value,
        },
    )

    return NotificationLogParseResult(
        outcome=outcome,
        schema_status=schema_status,
        parser_name=NOTIFICATION_LOG_PARSER_NAME,
        parser_version=NOTIFICATION_LOG_PARSER_VERSION,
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
        rows_preserved=len(records),
        rows_rejected=len(rejections),
        records=tuple(records),
        rejections=tuple(rejections),
        relationship_warnings=tuple(relationship_warnings),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "AndroidNotificationLogRecord",
    "INSPECTED_AOSP_NOTIFICATION_EVENT_LABELS",
    "NOTIFICATION_LOG_PARSER_NAME",
    "NOTIFICATION_LOG_PARSER_VERSION",
    "NotificationLogColumnSchema",
    "NotificationLogEventDecode",
    "NotificationLogForeignKeySchema",
    "NotificationLogParseResult",
    "NotificationLogProvenance",
    "NotificationLogRowRejection",
    "NotificationLogRowStatus",
    "NotificationLogSchemaStatus",
    "NotificationLogSchemaSummary",
    "decode_inspected_notification_log_event",
    "inspect_notification_log_schema",
    "parse_android_notification_log_view",
]
