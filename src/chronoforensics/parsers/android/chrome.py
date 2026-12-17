"""Read-only Android Chrome History database parser.

Operates strictly on verified WP4.2 ``SqliteViewPreparation`` instances and
copies prepared files into an isolated disposable temporary directory prior to
read-only SQLite inspection (``?mode=ro``, ``uri=True``, never ``immutable=1``).
Original evidence, acquired working copies, and prepared view directories are
never modified or touched with SQLite sidecars.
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

CHROME_PARSER_NAME = "android_chrome_history"
CHROME_PARSER_VERSION = "0.1.0"

WEBKIT_TO_UNIX_OFFSET_SECONDS = 11_644_473_600
WEBKIT_TO_UNIX_OFFSET_MICROSECONDS = 11_644_473_600_000_000

REQUIRED_CHROME_TABLES: tuple[str, ...] = ("urls", "visits")
OPTIONAL_CHROME_TABLES: tuple[str, ...] = (
    "downloads",
    "downloads_url_chains",
    "keyword_search_terms",
    "visit_source",
)
ALL_KNOWN_CHROME_TABLES: tuple[str, ...] = (*REQUIRED_CHROME_TABLES, *OPTIONAL_CHROME_TABLES)

CHROME_TABLE_REQUIRED_COLUMNS: dict[str, tuple[str, ...]] = {
    "urls": ("id", "url"),
    "visits": ("id", "url", "visit_time"),
    "downloads": ("id",),
    "downloads_url_chains": ("id", "chain_index", "url"),
    "keyword_search_terms": ("keyword_id", "url_id", "term"),
    "visit_source": ("id", "source"),
}

CHROME_TABLE_OPTIONAL_COLUMNS: dict[str, tuple[str, ...]] = {
    "urls": (
        "title",
        "visit_count",
        "typed_count",
        "last_visit_time",
        "hidden",
        "favicon_id",
    ),
    "visits": (
        "from_visit",
        "transition",
        "segment_id",
        "visit_duration",
        "incremented_omnibox_typed_score",
        "opener_visit",
        "is_known_to_sync",
        "consider_for_most_visited",
        "originator_cache_guid",
        "originator_visit_id",
        "originator_from_visit",
        "originator_opener_visit",
        "publicly_routable",
        "external_referrer_url",
        "visited_link_id",
        "app_id",
    ),
    "downloads": (
        "guid",
        "current_path",
        "target_path",
        "start_time",
        "received_bytes",
        "total_bytes",
        "state",
        "danger_type",
        "interrupt_reason",
        "hash",
        "end_time",
        "opened",
        "last_access_time",
        "transient",
        "referrer",
        "site_url",
        "tab_url",
        "tab_referrer_url",
        "http_method",
        "by_ext_id",
        "by_ext_name",
        "etag",
        "last_modified",
        "mime_type",
        "original_mime_type",
        "embedder_download_data",
    ),
    "downloads_url_chains": (),
    "keyword_search_terms": ("normalized_term",),
    "visit_source": (),
}

# Chromium ui::PageTransition core values (mask 0xFF). Version-aware interpretation required.
CHROMIUM_TRANSITION_CORE_LABELS: dict[int, str] = {
    0: "LINK",
    1: "TYPED",
    2: "AUTO_BOOKMARK",
    3: "AUTO_SUBFRAME",
    4: "MANUAL_SUBFRAME",
    5: "GENERATED",
    6: "AUTO_TOPLEVEL",
    7: "FORM_SUBMIT",
    8: "RELOAD",
    9: "KEYWORD",
    10: "KEYWORD_GENERATED",
}

# Chromium ui::PageTransition documented qualifier bit flags (within bits 8..31).
CHROMIUM_TRANSITION_QUALIFIER_FLAGS: dict[int, str] = {
    0x00800000: "BLOCKED",
    0x01000000: "FORWARD_BACK",
    0x02000000: "FROM_ADDRESS_BAR",
    0x04000000: "HOME_PAGE",
    0x08000000: "FROM_API",
    0x10000000: "CHAIN_START",
    0x20000000: "CHAIN_END",
    0x40000000: "CLIENT_REDIRECT",
    0x80000000: "SERVER_REDIRECT",
}

_KNOWN_QUALIFIER_MASK = 0xFF800000
_TRANSITION_CORE_MASK = 0x000000FF


class ChromeRowStatus(str, Enum):
    """Per-row parse outcome for Chromium History tables."""

    PARSED = "PARSED"
    PARTIALLY_PARSED = "PARTIALLY_PARSED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class ChromeColumnSchema:
    """Column metadata extracted via ``PRAGMA table_info``."""

    cid: int
    name: str
    declared_type: str
    notnull: bool
    default_value: str | None
    primary_key_index: int


@dataclass(frozen=True)
class ChromeTableSchema:
    """Per-table dynamic schema summary."""

    table_name: str
    columns: tuple[ChromeColumnSchema, ...]
    present_column_names: tuple[str, ...]
    missing_required_columns: tuple[str, ...]
    present_optional_columns: tuple[str, ...]
    missing_optional_columns: tuple[str, ...]
    unknown_columns: tuple[str, ...]


@dataclass(frozen=True)
class ChromeSchemaSummary:
    """Whole-database schema inspection summary for Chromium ``History``."""

    discovered_objects: tuple[str, ...]
    present_known_tables: tuple[str, ...]
    missing_required_tables: tuple[str, ...]
    missing_optional_tables: tuple[str, ...]
    unfamiliar_tables: tuple[str, ...]
    tables: tuple[tuple[str, ChromeTableSchema], ...]
    schema_digest: str


@dataclass(frozen=True)
class ChromeProvenance:
    """Row-level evidentiary provenance tracing back to source artifact and view."""

    source_artifact_id: str
    source_db_sha256: str
    evidence_view_kind: str
    view_main_db_path: str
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
        if self.table_name not in ALL_KNOWN_CHROME_TABLES:
            raise ValueError(f"Unsupported Chrome table_name {self.table_name!r}")
        if not isinstance(self.row_locator, str) or not self.row_locator.strip():
            raise ValueError("row_locator must be a non-empty string.")
        if not isinstance(self.storage_origin, StorageOrigin):
            raise TypeError("storage_origin must be a StorageOrigin.")
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or not isinstance(self.user_id, int) or self.user_id < 0
        ):
            raise ValueError("user_id must be a non-negative integer or None.")


@dataclass(frozen=True)
class ChromeDurationValue:
    """Duration value (e.g. ``visits.visit_duration``) separated from epoch timestamps."""

    raw_value: Any
    raw_field_name: str
    unit: TimestampUnit
    microseconds: int | None
    status: str
    note: str | None = None


@dataclass(frozen=True)
class ChromeTransitionInfo:
    """Decoded Chromium transition flags retaining the unmodified raw integer."""

    raw_value: int | None
    core_code: int | None
    core_label: str | None
    qualifier_flags: tuple[str, ...]
    unknown_bits_mask: int
    version_note: str = (
        "Chromium PageTransition values are version-dependent; raw integer is preserved "
        "and core/qualifier flags do not prove physical human clicks or keystrokes."
    )


@dataclass(frozen=True)
class ChromeRowRejection:
    """Explicit record for a malformed row rejected during Chrome History extraction."""

    table_name: str
    row_locator: str
    row_index: int
    raw_primary_key_repr: str | None
    error: str
    source_artifact_id: str


def _quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _freeze_raw_sqlite_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str, bytes)):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float from SQLite: {value!r}")
        return value
    return str(value)


def _normalize_raw_pairs(pairs: Iterable[tuple[str, Any]]) -> tuple[tuple[str, Any], ...]:
    items = [(str(k), _freeze_raw_sqlite_value(v)) for k, v in pairs]
    items.sort(key=lambda pair: pair[0])
    return tuple(items)


def _normalize_id_payload_raw_pairs(pairs: tuple[tuple[str, Any], ...]) -> list[list[Any]]:
    return [[k, v] for k, v in pairs]


@dataclass(frozen=True)
class ChromeUrlRecord:
    """Extracted row from Chromium ``urls`` table."""

    event_id: str
    last_visit_timeline_entry_id: str | None
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    url_id: int
    url: str
    title: str | None = None
    visit_count: int | None = None
    typed_count: int | None = None
    last_visit_timestamp: TimestampRecord | None = None
    hidden: int | None = None
    favicon_id: int | None = None
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        if self.last_visit_timeline_entry_id is not None:
            validate_identifier(self.last_visit_timeline_entry_id, expected_prefix="te_")
        if not isinstance(self.row_status, ChromeRowStatus) or self.row_status == ChromeRowStatus.REJECTED:
            raise ValueError("ChromeUrlRecord row_status must be PARSED or PARTIALLY_PARSED.")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class ChromeVisitRecord:
    """Extracted row from Chromium ``visits`` table preserving relational IDs."""

    event_id: str
    visit_timeline_entry_id: str
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    visit_id: int
    url_id: int
    visit_timestamp: TimestampRecord
    visit_duration: ChromeDurationValue | None = None
    from_visit: int | None = None
    opener_visit: int | None = None
    transition: ChromeTransitionInfo | None = None
    segment_id: int | None = None
    incremented_omnibox_typed_score: int | None = None
    is_known_to_sync: int | None = None
    consider_for_most_visited: int | None = None
    originator_cache_guid: str | None = None
    originator_visit_id: int | None = None
    originator_from_visit: int | None = None
    originator_opener_visit: int | None = None
    publicly_routable: int | None = None
    external_referrer_url: str | None = None
    visited_link_id: int | None = None
    app_id: str | None = None
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        validate_identifier(self.visit_timeline_entry_id, expected_prefix="te_")
        if not isinstance(self.row_status, ChromeRowStatus) or self.row_status == ChromeRowStatus.REJECTED:
            raise ValueError("ChromeVisitRecord row_status must be PARSED or PARTIALLY_PARSED.")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))

    def to_timeline_entry(self) -> TimelineEntry:
        """Materialize a WP4.1 ``TimelineEntry`` anchored to ``visits.visit_time``."""
        return TimelineEntry(
            timeline_entry_id=self.visit_timeline_entry_id,
            artifact_id=self.provenance.source_artifact_id,
            timestamp=self.visit_timestamp,
            storage_origin=self.provenance.storage_origin,
            record_locator=f"{self.provenance.row_locator}:visit_time",
            user_id=self.provenance.user_id,
            attributes={
                "parser_name": self.provenance.parser_name,
                "parser_version": self.provenance.parser_version,
                "view_kind": self.provenance.evidence_view_kind,
                "table_name": "visits",
                "visit_id": self.visit_id,
                "url_id": self.url_id,
                "from_visit": self.from_visit,
                "opener_visit": self.opener_visit,
                "raw_transition": (
                    self.transition.raw_value if self.transition is not None else None
                ),
                "is_known_to_sync": self.is_known_to_sync,
            },
        )

    def to_event(self) -> Event:
        """Materialize a WP4.1 ``Event`` representing the Chromium visit record."""
        entry = self.to_timeline_entry()
        core_label = (
            self.transition.core_label.lower()
            if self.transition is not None and self.transition.core_label is not None
            else "unknown"
        )
        return Event(
            event_id=self.event_id,
            event_kind=f"android.chrome.visit.{core_label}",
            primary_timestamp=self.visit_timestamp,
            timeline_entry_ids=(entry.timeline_entry_id,),
            artifact_ids=(self.provenance.source_artifact_id,),
            storage_origin=self.provenance.storage_origin,
            user_id=self.provenance.user_id,
            attributes={
                "parser_name": self.provenance.parser_name,
                "parser_version": self.provenance.parser_version,
                "view_kind": self.provenance.evidence_view_kind,
                "table_name": "visits",
                "visit_id": self.visit_id,
                "url_id": self.url_id,
                "row_locator": self.provenance.row_locator,
            },
        )


@dataclass(frozen=True)
class ChromeDownloadRecord:
    """Extracted row from Chromium ``downloads`` table."""

    event_id: str
    start_timeline_entry_id: str | None
    end_timeline_entry_id: str | None
    last_access_timeline_entry_id: str | None
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    download_id: int
    guid: str | None = None
    current_path: str | None = None
    target_path: str | None = None
    start_timestamp: TimestampRecord | None = None
    end_timestamp: TimestampRecord | None = None
    last_access_timestamp: TimestampRecord | None = None
    received_bytes: int | None = None
    total_bytes: int | None = None
    state: int | None = None
    danger_type: int | None = None
    interrupt_reason: int | None = None
    hash_bytes: bytes | None = None
    opened: int | None = None
    transient: int | None = None
    referrer: str | None = None
    site_url: str | None = None
    tab_url: str | None = None
    tab_referrer_url: str | None = None
    http_method: str | None = None
    by_ext_id: str | None = None
    by_ext_name: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    mime_type: str | None = None
    original_mime_type: str | None = None
    url_chain: tuple[str, ...] = ()
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        for te_id in (
            self.start_timeline_entry_id,
            self.end_timeline_entry_id,
            self.last_access_timeline_entry_id,
        ):
            if te_id is not None:
                validate_identifier(te_id, expected_prefix="te_")
        if not isinstance(self.row_status, ChromeRowStatus) or self.row_status == ChromeRowStatus.REJECTED:
            raise ValueError("ChromeDownloadRecord row_status must be PARSED or PARTIALLY_PARSED.")
        object.__setattr__(self, "url_chain", tuple(self.url_chain))
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class ChromeDownloadUrlChainRecord:
    """Extracted row from Chromium ``downloads_url_chains`` table."""

    event_id: str
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    download_id: int
    chain_index: int
    url: str
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class ChromeKeywordSearchTermRecord:
    """Extracted row from Chromium ``keyword_search_terms`` table."""

    event_id: str
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    keyword_id: int
    url_id: int
    term: str
    normalized_term: str | None = None
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class ChromeVisitSourceRecord:
    """Extracted row from Chromium ``visit_source`` table."""

    event_id: str
    row_status: ChromeRowStatus
    provenance: ChromeProvenance
    visit_id: int
    raw_source: int
    source_interpretation_note: str = (
        "Visit source integer is preserved verbatim; Chromium enum semantics are version-dependent."
    )
    raw_columns: tuple[tuple[str, Any], ...] = ()
    extra_raw_columns: tuple[tuple[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        validate_identifier(self.event_id, expected_prefix="ev_")
        object.__setattr__(self, "raw_columns", _normalize_raw_pairs(self.raw_columns))
        object.__setattr__(self, "extra_raw_columns", _normalize_raw_pairs(self.extra_raw_columns))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "errors", tuple(self.errors))


@dataclass(frozen=True)
class ChromeParseResult:
    """Structured outcome of parsing an Android Chrome ``History`` evidence view."""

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
    schema_summary: ChromeSchemaSummary | None
    urls: tuple[ChromeUrlRecord, ...]
    visits: tuple[ChromeVisitRecord, ...]
    downloads: tuple[ChromeDownloadRecord, ...]
    download_url_chains: tuple[ChromeDownloadUrlChainRecord, ...]
    keyword_search_terms: tuple[ChromeKeywordSearchTermRecord, ...]
    visit_sources: tuple[ChromeVisitSourceRecord, ...]
    rejections: tuple[ChromeRowRejection, ...]
    rows_discovered_by_table: tuple[tuple[str, int], ...]
    rows_parsed_by_table: tuple[tuple[str, int], ...]
    rows_partially_parsed: int
    rows_rejected: int
    relationship_warnings: tuple[str, ...]
    warnings: tuple[str, ...]
    errors: tuple[str, ...]
    limitations: tuple[str, ...]
    audit_record: OperationAuditRecord

    def to_timeline_entries(self) -> tuple[TimelineEntry, ...]:
        """Materialize WP4.1 ``TimelineEntry`` records from extracted visit timestamps."""
        return tuple(v.to_timeline_entry() for v in self.visits)

    def to_events(self) -> tuple[Event, ...]:
        """Materialize WP4.1 ``Event`` objects from extracted visit records."""
        return tuple(v.to_event() for v in self.visits)


def _compute_chrome_schema_digest(tables: tuple[tuple[str, ChromeTableSchema], ...]) -> str:
    payload = [
        {
            "table_name": tname,
            "columns": [
                {
                    "cid": c.cid,
                    "name": c.name,
                    "declared_type": c.declared_type,
                    "notnull": c.notnull,
                    "default_value": c.default_value,
                    "primary_key_index": c.primary_key_index,
                }
                for c in schema.columns
            ],
        }
        for tname, schema in tables
    ]
    return hashlib.sha256(
        canonical_encode_value({"database": "chrome_history", "tables": payload})
    ).hexdigest()


def inspect_chrome_schema(
    conn: sqlite3.Connection,
) -> tuple[ChromeSchemaSummary | None, list[str], list[str], set[str]]:
    """Inspect Chromium ``History`` tables dynamically on a read-only connection."""
    warnings: list[str] = []
    errors: list[str] = []

    master_rows = conn.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name"
    ).fetchall()
    discovered_objects = tuple(f"{str(r[0])}:{str(r[1])}" for r in master_rows)

    base_tables = {str(r[1]): str(r[0]) for r in master_rows if str(r[0]) == "table"}
    non_table_known = [
        f"{str(r[0])}:{str(r[1])}"
        for r in master_rows
        if str(r[1]).lower() in ALL_KNOWN_CHROME_TABLES and str(r[0]) != "table"
    ]
    if non_table_known:
        errors.append(
            f"Unsupported Chromium schema objects (expected base table): {non_table_known}."
        )

    present_known: list[str] = []
    missing_required: list[str] = []
    missing_optional: list[str] = []
    unfamiliar_tables: list[str] = sorted(
        tname for tname in base_tables if tname not in ALL_KNOWN_CHROME_TABLES
    )

    for req_tbl in REQUIRED_CHROME_TABLES:
        if req_tbl in base_tables:
            present_known.append(req_tbl)
        else:
            missing_required.append(req_tbl)
    for opt_tbl in OPTIONAL_CHROME_TABLES:
        if opt_tbl in base_tables:
            present_known.append(opt_tbl)
        else:
            missing_optional.append(opt_tbl)

    if missing_required:
        errors.append(
            "Missing required Chromium History table(s): " + ", ".join(missing_required)
        )
    if missing_optional:
        warnings.append(
            "Optional Chromium History table(s) absent: " + ", ".join(missing_optional)
        )
    if unfamiliar_tables:
        warnings.append(
            "Unfamiliar non-standard table(s) observed and left uninterpreted: "
            + ", ".join(unfamiliar_tables)
        )

    table_schemas: list[tuple[str, ChromeTableSchema]] = []
    disabled_tables: set[str] = set()

    for tname in sorted(present_known):
        col_rows = conn.execute(f"PRAGMA table_info({_quote_sqlite_identifier(tname)})").fetchall()
        cols: list[ChromeColumnSchema] = []
        seen_cols: set[str] = set()
        dup_found = False
        for c in col_rows:
            cname = str(c[1])
            if not cname or cname in seen_cols:
                errors.append(f"Table '{tname}' has invalid or duplicate column name {cname!r}.")
                disabled_tables.add(tname)
                dup_found = True
                break
            seen_cols.add(cname)
            cols.append(
                ChromeColumnSchema(
                    cid=int(c[0]),
                    name=cname,
                    declared_type=str(c[2] or ""),
                    notnull=bool(c[3]),
                    default_value=None if c[4] is None else str(c[4]),
                    primary_key_index=int(c[5]),
                )
            )
        if dup_found:
            continue

        present_names = tuple(c.name for c in cols)
        present_set = set(present_names)
        req_cols = CHROME_TABLE_REQUIRED_COLUMNS[tname]
        opt_cols = CHROME_TABLE_OPTIONAL_COLUMNS[tname]
        known_set = set(req_cols) | set(opt_cols)

        miss_req_cols = tuple(c for c in req_cols if c not in present_set)
        pres_opt_cols = tuple(c for c in opt_cols if c in present_set)
        miss_opt_cols = tuple(c for c in opt_cols if c not in present_set)
        unk_cols = tuple(c for c in present_names if c not in known_set)

        if miss_req_cols:
            errors.append(
                f"Table '{tname}' is missing required column(s): {', '.join(miss_req_cols)}."
            )
            disabled_tables.add(tname)
        if miss_opt_cols:
            warnings.append(
                f"Table '{tname}' missing optional column(s): {', '.join(miss_opt_cols)}."
            )
        if unk_cols:
            warnings.append(
                f"Table '{tname}' contains unknown column(s) preserved raw: {', '.join(unk_cols)}."
            )

        table_schemas.append(
            (
                tname,
                ChromeTableSchema(
                    table_name=tname,
                    columns=tuple(cols),
                    present_column_names=present_names,
                    missing_required_columns=miss_req_cols,
                    present_optional_columns=pres_opt_cols,
                    missing_optional_columns=miss_opt_cols,
                    unknown_columns=unk_cols,
                ),
            )
        )

    tables_tuple = tuple(table_schemas)
    summary = ChromeSchemaSummary(
        discovered_objects=discovered_objects,
        present_known_tables=tuple(sorted(present_known)),
        missing_required_tables=tuple(missing_required),
        missing_optional_tables=tuple(missing_optional),
        unfamiliar_tables=tuple(unfamiliar_tables),
        tables=tables_tuple,
        schema_digest=_compute_chrome_schema_digest(tables_tuple),
    )
    return summary, warnings, errors, disabled_tables


def decode_chrome_transition(
    raw_transition: Any,
    row_locator: str,
    row_warnings: list[str],
    row_errors: list[str],
) -> ChromeTransitionInfo | None:
    """Decode Chromium transition bits without discarding raw value or inventing semantics."""
    if raw_transition is None:
        row_warnings.append(f"[{row_locator}] transition is SQL NULL.")
        return None
    if isinstance(raw_transition, bool) or not isinstance(raw_transition, int):
        row_errors.append(
            f"[{row_locator}] transition expected integer or NULL, got {type(raw_transition).__name__}."
        )
        return None

    # Handle 32-bit unsigned bitmask cleanly (Chromium writes 32-bit unsigned or signed int32).
    if -0x80000000 <= raw_transition <= 0xFFFFFFFF:
        bits32 = raw_transition & 0xFFFFFFFF
        extra_high_bits = 0
    else:
        bits32 = raw_transition & 0xFFFFFFFF
        extra_high_bits = raw_transition & ~0xFFFFFFFF
        row_warnings.append(
            f"[{row_locator}] transition={raw_transition} exceeds 32-bit mask range."
        )

    core_code = bits32 & _TRANSITION_CORE_MASK
    if core_code in CHROMIUM_TRANSITION_CORE_LABELS:
        core_label = CHROMIUM_TRANSITION_CORE_LABELS[core_code]
    else:
        core_label = "UNKNOWN_TRANSITION_CORE"
        row_warnings.append(
            f"[{row_locator}] Unknown Chromium transition core code {core_code} (raw={raw_transition})."
        )

    flags = tuple(
        sorted(
            name
            for mask, name in CHROMIUM_TRANSITION_QUALIFIER_FLAGS.items()
            if (bits32 & mask) != 0
        )
    )
    unknown_bits = (bits32 & ~(_TRANSITION_CORE_MASK | _KNOWN_QUALIFIER_MASK)) | extra_high_bits
    if unknown_bits != 0:
        row_warnings.append(
            f"[{row_locator}] Transition contains unknown qualifier/reserved bits "
            f"(mask={hex(unknown_bits)}, raw={raw_transition})."
        )

    return ChromeTransitionInfo(
        raw_value=raw_transition,
        core_code=core_code,
        core_label=core_label,
        qualifier_flags=flags,
        unknown_bits_mask=unknown_bits,
    )


def _parse_webkit_timestamp(
    *,
    raw_value: Any,
    table_name: str,
    field_name: str,
    row_locator: str,
    source_artifact_id: str,
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[TimestampRecord | None, list[str], list[str], bool]:
    """Parse Chromium WebKit microsecond epoch timestamp without dropping raw values."""
    warnings: list[str] = []
    errors: list[str] = []

    if isinstance(raw_value, (bytes, bytearray, memoryview, bool)) or (
        isinstance(raw_value, float) and not math.isfinite(raw_value)
    ):
        errors.append(
            f"[{row_locator}] Column '{table_name}.{field_name}' contains unsupported SQLite type "
            f"{type(raw_value).__name__}."
        )
        return None, warnings, errors, True

    ts = interpret_timestamp(
        raw_value=raw_value,
        raw_field_name=f"{table_name}.{field_name}",
        source_artifact_id=source_artifact_id,
        unit=TimestampUnit.MICROSECONDS,
        epoch=TimestampEpoch.WEBKIT_1601,
        zero_policy=zero_policy,
        sub_microsecond_policy=sub_microsecond_policy,
    )

    if ts.status == TimestampInterpretationStatus.NULL:
        if table_name == "visits" and field_name == "visit_time":
            warnings.append(f"[{row_locator}] visits.visit_time is SQL NULL.")
    elif ts.interpretation_method in (
        "numeric_validation_failed",
        "range_overflow",
        "sub_microsecond_rejected",
    ):
        errors.append(
            f"[{row_locator}] '{table_name}.{field_name}' timestamp conversion failed "
            f"({ts.interpretation_method}): {ts.interpretation_note or 'uninterpreted'}"
        )
    elif ts.status == TimestampInterpretationStatus.VALID_NUMERIC and ts.normalized_utc is not None:
        if ts.normalized_utc < datetime(1601, 1, 1, tzinfo=timezone.utc):
            warnings.append(
                f"[{row_locator}] '{table_name}.{field_name}' has negative raw value {ts.raw_value!r} "
                "(before 1601-01-01 UTC WebKit epoch)."
            )

    return ts, warnings, errors, False


def _parse_duration_microseconds(
    raw_value: Any,
    row_locator: str,
    row_warnings: list[str],
    row_errors: list[str],
) -> ChromeDurationValue:
    """Represent ``visits.visit_duration`` explicitly without epoch timestamp conversion."""
    if raw_value is None:
        return ChromeDurationValue(
            raw_value=None,
            raw_field_name="visits.visit_duration",
            unit=TimestampUnit.MICROSECONDS,
            microseconds=None,
            status="NULL",
        )
    if isinstance(raw_value, bool) or not isinstance(raw_value, int):
        row_errors.append(
            f"[{row_locator}] Column 'visits.visit_duration' expected integer microseconds or NULL, "
            f"got {type(raw_value).__name__}."
        )
        frozen = _freeze_raw_sqlite_value(raw_value)
        return ChromeDurationValue(
            raw_value=frozen,
            raw_field_name="visits.visit_duration",
            unit=TimestampUnit.MICROSECONDS,
            microseconds=None,
            status="UNINTERPRETED",
            note=f"Non-integer duration value ({type(raw_value).__name__}).",
        )
    if raw_value < 0:
        row_warnings.append(
            f"[{row_locator}] visits.visit_duration has negative raw value {raw_value}."
        )
        return ChromeDurationValue(
            raw_value=raw_value,
            raw_field_name="visits.visit_duration",
            unit=TimestampUnit.MICROSECONDS,
            microseconds=None,
            status="NEGATIVE_DURATION",
            note="Negative microsecond duration preserved raw without conversion.",
        )
    if raw_value == 0:
        return ChromeDurationValue(
            raw_value=0,
            raw_field_name="visits.visit_duration",
            unit=TimestampUnit.MICROSECONDS,
            microseconds=0,
            status="ZERO_DURATION",
        )
    return ChromeDurationValue(
        raw_value=raw_value,
        raw_field_name="visits.visit_duration",
        unit=TimestampUnit.MICROSECONDS,
        microseconds=raw_value,
        status="VALID_DURATION",
    )


def _opt_int(
    table_name: str, col_name: str, raw_val: Any, row_locator: str, row_errors: list[str]
) -> int | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, bool) or not isinstance(raw_val, int):
        row_errors.append(
            f"[{row_locator}] '{table_name}.{col_name}' expected int or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _opt_str(
    table_name: str, col_name: str, raw_val: Any, row_locator: str, row_errors: list[str]
) -> str | None:
    if raw_val is None:
        return None
    if not isinstance(raw_val, str):
        # Never expose raw URL or search text in error strings.
        row_errors.append(
            f"[{row_locator}] '{table_name}.{col_name}' expected text or NULL, got {type(raw_val).__name__}."
        )
        return None
    return raw_val


def _opt_bytes(
    table_name: str, col_name: str, raw_val: Any, row_locator: str, row_errors: list[str]
) -> bytes | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, (bytes, bytearray, memoryview)):
        return bytes(raw_val)
    row_errors.append(
        f"[{row_locator}] '{table_name}.{col_name}' expected blob or NULL, got {type(raw_val).__name__}."
    )
    return None


def _build_provenance(
    *,
    template: Mapping[str, Any],
    table_name: str,
    row_pk: Any,
    row_locator: str,
    schema_digest: str,
) -> ChromeProvenance:
    return ChromeProvenance(
        source_artifact_id=template["source_artifact_id"],
        source_db_sha256=template["source_db_sha256"],
        evidence_view_kind=template["evidence_view_kind"],
        view_main_db_path=template["view_main_db_path"],
        excludes_sidecars=template["excludes_sidecars"],
        source_wal_artifact_id=template["source_wal_artifact_id"],
        source_shm_artifact_id=template["source_shm_artifact_id"],
        table_name=table_name,
        row_primary_key=row_pk,
        row_locator=row_locator,
        parser_name=CHROME_PARSER_NAME,
        parser_version=CHROME_PARSER_VERSION,
        schema_digest=schema_digest,
        storage_origin=template["storage_origin"],
        user_id=template["user_id"],
    )


def _row_id_payload(
    *,
    prov: ChromeProvenance,
    raw_pairs: tuple[tuple[str, Any], ...],
) -> dict[str, Any]:
    return {
        "parser_name": CHROME_PARSER_NAME,
        "parser_version": CHROME_PARSER_VERSION,
        "source_artifact_id": prov.source_artifact_id,
        "source_db_sha256": prov.source_db_sha256,
        "evidence_view_kind": prov.evidence_view_kind,
        "excludes_sidecars": prov.excludes_sidecars,
        "source_wal_artifact_id": prov.source_wal_artifact_id,
        "source_shm_artifact_id": prov.source_shm_artifact_id,
        "table_name": prov.table_name,
        "schema_digest": prov.schema_digest,
        "row_primary_key": prov.row_primary_key,
        "row_locator": prov.row_locator,
        "raw_columns": _normalize_id_payload_raw_pairs(raw_pairs),
    }


def _extract_urls(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[list[ChromeUrlRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('urls')} ORDER BY {_quote_sqlite_identifier('id')} ASC"
    ).fetchall()
    out: list[ChromeUrlRecord] = []
    rejections: list[ChromeRowRejection] = []
    seen_ids: set[int] = set()
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_id = rmap["id"]
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            rejections.append(
                ChromeRowRejection(
                    table_name="urls",
                    row_locator=f"sqlite:urls:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None if raw_id is None else f"<{type(raw_id).__name__}>",
                    error=f"Invalid or missing 'urls.id': expected int, got {type(raw_id).__name__}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        if raw_id in seen_ids:
            rejections.append(
                ChromeRowRejection(
                    table_name="urls",
                    row_locator=f"sqlite:urls:id={raw_id}:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Duplicate primary key 'urls.id'={raw_id}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        seen_ids.add(raw_id)
        locator = f"sqlite:urls:id={raw_id}"

        raw_url = rmap["url"]
        if not isinstance(raw_url, str):
            rejections.append(
                ChromeRowRejection(
                    table_name="urls",
                    row_locator=locator,
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Invalid or NULL required column 'urls.url': expected str, got {type(raw_url).__name__}.",
                    source_artifact_id=art_id,
                )
            )
            continue

        rw: list[str] = []
        re: list[str] = []
        last_ts: TimestampRecord | None = None
        if "last_visit_time" in rmap:
            last_ts, tw, te, _ = _parse_webkit_timestamp(
                raw_value=rmap["last_visit_time"],
                table_name="urls",
                field_name="last_visit_time",
                row_locator=locator,
                source_artifact_id=art_id,
                zero_policy=zero_policy,
                sub_microsecond_policy=sub_microsecond_policy,
            )
            rw.extend(tw)
            re.extend(te)

        title = _opt_str("urls", "title", rmap.get("title"), locator, re) if "title" in rmap else None
        visit_count = (
            _opt_int("urls", "visit_count", rmap.get("visit_count"), locator, re)
            if "visit_count" in rmap
            else None
        )
        typed_count = (
            _opt_int("urls", "typed_count", rmap.get("typed_count"), locator, re)
            if "typed_count" in rmap
            else None
        )
        hidden = _opt_int("urls", "hidden", rmap.get("hidden"), locator, re) if "hidden" in rmap else None
        favicon_id = (
            _opt_int("urls", "favicon_id", rmap.get("favicon_id"), locator, re)
            if "favicon_id" in rmap
            else None
        )

        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="urls",
            row_pk=raw_id,
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        ev_id = make_event_id(id_base)
        te_id = (
            make_timeline_entry_id({**id_base, "timestamp_field": "last_visit_time"})
            if last_ts is not None
            else None
        )

        out.append(
            ChromeUrlRecord(
                event_id=ev_id,
                last_visit_timeline_entry_id=te_id,
                row_status=ChromeRowStatus.PARTIALLY_PARSED if re else ChromeRowStatus.PARSED,
                provenance=prov,
                url_id=raw_id,
                url=raw_url,
                title=title,
                visit_count=visit_count,
                typed_count=typed_count,
                last_visit_timestamp=last_ts,
                hidden=hidden,
                favicon_id=favicon_id,
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
                warnings=rw,
                errors=re,
            )
        )
    return out, rejections, len(rows)


def _extract_visits(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[list[ChromeVisitRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('visits')} ORDER BY {_quote_sqlite_identifier('id')} ASC"
    ).fetchall()
    out: list[ChromeVisitRecord] = []
    rejections: list[ChromeRowRejection] = []
    seen_ids: set[int] = set()
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_id = rmap["id"]
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            rejections.append(
                ChromeRowRejection(
                    table_name="visits",
                    row_locator=f"sqlite:visits:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None if raw_id is None else f"<{type(raw_id).__name__}>",
                    error=f"Invalid or missing 'visits.id': expected int, got {type(raw_id).__name__}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        if raw_id in seen_ids:
            rejections.append(
                ChromeRowRejection(
                    table_name="visits",
                    row_locator=f"sqlite:visits:id={raw_id}:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Duplicate primary key 'visits.id'={raw_id}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        seen_ids.add(raw_id)
        locator = f"sqlite:visits:id={raw_id}"

        raw_url_id = rmap["url"]
        if isinstance(raw_url_id, bool) or not isinstance(raw_url_id, int):
            rejections.append(
                ChromeRowRejection(
                    table_name="visits",
                    row_locator=locator,
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Invalid or NULL required column 'visits.url': expected int, got {type(raw_url_id).__name__}.",
                    source_artifact_id=art_id,
                )
            )
            continue

        rw: list[str] = []
        re: list[str] = []
        vts, tw, te, unsupported = _parse_webkit_timestamp(
            raw_value=rmap["visit_time"],
            table_name="visits",
            field_name="visit_time",
            row_locator=locator,
            source_artifact_id=art_id,
            zero_policy=zero_policy,
            sub_microsecond_policy=sub_microsecond_policy,
        )
        rw.extend(tw)
        re.extend(te)
        if unsupported or vts is None:
            rejections.append(
                ChromeRowRejection(
                    table_name="visits",
                    row_locator=locator,
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error="; ".join(te) if te else "Unsupported 'visits.visit_time' value.",
                    source_artifact_id=art_id,
                )
            )
            continue

        duration = (
            _parse_duration_microseconds(rmap["visit_duration"], locator, rw, re)
            if "visit_duration" in rmap
            else None
        )
        transition = (
            decode_chrome_transition(rmap["transition"], locator, rw, re)
            if "transition" in rmap
            else None
        )

        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="visits",
            row_pk=raw_id,
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        ev_id = make_event_id(id_base)
        te_id = make_timeline_entry_id({**id_base, "timestamp_field": "visit_time"})

        out.append(
            ChromeVisitRecord(
                event_id=ev_id,
                visit_timeline_entry_id=te_id,
                row_status=ChromeRowStatus.PARTIALLY_PARSED if re else ChromeRowStatus.PARSED,
                provenance=prov,
                visit_id=raw_id,
                url_id=raw_url_id,
                visit_timestamp=vts,
                visit_duration=duration,
                from_visit=_opt_int("visits", "from_visit", rmap.get("from_visit"), locator, re) if "from_visit" in rmap else None,
                opener_visit=_opt_int("visits", "opener_visit", rmap.get("opener_visit"), locator, re) if "opener_visit" in rmap else None,
                transition=transition,
                segment_id=_opt_int("visits", "segment_id", rmap.get("segment_id"), locator, re) if "segment_id" in rmap else None,
                incremented_omnibox_typed_score=_opt_int("visits", "incremented_omnibox_typed_score", rmap.get("incremented_omnibox_typed_score"), locator, re) if "incremented_omnibox_typed_score" in rmap else None,
                is_known_to_sync=_opt_int("visits", "is_known_to_sync", rmap.get("is_known_to_sync"), locator, re) if "is_known_to_sync" in rmap else None,
                consider_for_most_visited=_opt_int("visits", "consider_for_most_visited", rmap.get("consider_for_most_visited"), locator, re) if "consider_for_most_visited" in rmap else None,
                originator_cache_guid=_opt_str("visits", "originator_cache_guid", rmap.get("originator_cache_guid"), locator, re) if "originator_cache_guid" in rmap else None,
                originator_visit_id=_opt_int("visits", "originator_visit_id", rmap.get("originator_visit_id"), locator, re) if "originator_visit_id" in rmap else None,
                originator_from_visit=_opt_int("visits", "originator_from_visit", rmap.get("originator_from_visit"), locator, re) if "originator_from_visit" in rmap else None,
                originator_opener_visit=_opt_int("visits", "originator_opener_visit", rmap.get("originator_opener_visit"), locator, re) if "originator_opener_visit" in rmap else None,
                publicly_routable=_opt_int("visits", "publicly_routable", rmap.get("publicly_routable"), locator, re) if "publicly_routable" in rmap else None,
                external_referrer_url=_opt_str("visits", "external_referrer_url", rmap.get("external_referrer_url"), locator, re) if "external_referrer_url" in rmap else None,
                visited_link_id=_opt_int("visits", "visited_link_id", rmap.get("visited_link_id"), locator, re) if "visited_link_id" in rmap else None,
                app_id=_opt_str("visits", "app_id", rmap.get("app_id"), locator, re) if "app_id" in rmap else None,
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
                warnings=rw,
                errors=re,
            )
        )
    return out, rejections, len(rows)


def _extract_download_url_chains(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
) -> tuple[list[ChromeDownloadUrlChainRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('downloads_url_chains')} "
        f"ORDER BY {_quote_sqlite_identifier('id')} ASC, {_quote_sqlite_identifier('chain_index')} ASC"
    ).fetchall()
    out: list[ChromeDownloadUrlChainRecord] = []
    rejections: list[ChromeRowRejection] = []
    seen_keys: set[tuple[int, int]] = set()
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_id = rmap["id"]
        raw_cidx = rmap["chain_index"]
        raw_url = rmap["url"]
        if (
            isinstance(raw_id, bool)
            or not isinstance(raw_id, int)
            or isinstance(raw_cidx, bool)
            or not isinstance(raw_cidx, int)
            or not isinstance(raw_url, str)
        ):
            rejections.append(
                ChromeRowRejection(
                    table_name="downloads_url_chains",
                    row_locator=f"sqlite:downloads_url_chains:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None,
                    error="Invalid required column in 'downloads_url_chains' (expected int id, int chain_index, str url).",
                    source_artifact_id=art_id,
                )
            )
            continue

        key = (raw_id, raw_cidx)
        if key in seen_keys:
            rejections.append(
                ChromeRowRejection(
                    table_name="downloads_url_chains",
                    row_locator=f"sqlite:downloads_url_chains:id={raw_id}:chain_index={raw_cidx}:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=f"{raw_id}:{raw_cidx}",
                    error=f"Duplicate key (id={raw_id}, chain_index={raw_cidx}) in 'downloads_url_chains'.",
                    source_artifact_id=art_id,
                )
            )
            continue
        seen_keys.add(key)

        locator = f"sqlite:downloads_url_chains:id={raw_id}:chain_index={raw_cidx}"
        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="downloads_url_chains",
            row_pk=[raw_id, raw_cidx],
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        out.append(
            ChromeDownloadUrlChainRecord(
                event_id=make_event_id(id_base),
                row_status=ChromeRowStatus.PARSED,
                provenance=prov,
                download_id=raw_id,
                chain_index=raw_cidx,
                url=raw_url,
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
            )
        )
    return out, rejections, len(rows)


def _extract_downloads(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
    chain_by_download_id: Mapping[int, tuple[str, ...]],
    zero_policy: ZeroTimestampPolicy,
    sub_microsecond_policy: SubMicrosecondPolicy,
) -> tuple[list[ChromeDownloadRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('downloads')} ORDER BY {_quote_sqlite_identifier('id')} ASC"
    ).fetchall()
    out: list[ChromeDownloadRecord] = []
    rejections: list[ChromeRowRejection] = []
    seen_ids: set[int] = set()
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_id = rmap["id"]
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            rejections.append(
                ChromeRowRejection(
                    table_name="downloads",
                    row_locator=f"sqlite:downloads:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None if raw_id is None else f"<{type(raw_id).__name__}>",
                    error=f"Invalid or missing 'downloads.id': expected int, got {type(raw_id).__name__}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        if raw_id in seen_ids:
            rejections.append(
                ChromeRowRejection(
                    table_name="downloads",
                    row_locator=f"sqlite:downloads:id={raw_id}:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Duplicate primary key 'downloads.id'={raw_id}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        seen_ids.add(raw_id)
        locator = f"sqlite:downloads:id={raw_id}"

        rw: list[str] = []
        re: list[str] = []
        ts_results: dict[str, TimestampRecord | None] = {}
        for ts_col in ("start_time", "end_time", "last_access_time"):
            if ts_col in rmap:
                ts_rec, tw, te, _ = _parse_webkit_timestamp(
                    raw_value=rmap[ts_col],
                    table_name="downloads",
                    field_name=ts_col,
                    row_locator=locator,
                    source_artifact_id=art_id,
                    zero_policy=zero_policy,
                    sub_microsecond_policy=sub_microsecond_policy,
                )
                rw.extend(tw)
                re.extend(te)
                ts_results[ts_col] = ts_rec
            else:
                ts_results[ts_col] = None

        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="downloads",
            row_pk=raw_id,
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        ev_id = make_event_id(id_base)

        start_te_id = (
            make_timeline_entry_id({**id_base, "timestamp_field": "start_time"})
            if ts_results["start_time"] is not None
            else None
        )
        end_te_id = (
            make_timeline_entry_id({**id_base, "timestamp_field": "end_time"})
            if ts_results["end_time"] is not None
            else None
        )
        access_te_id = (
            make_timeline_entry_id({**id_base, "timestamp_field": "last_access_time"})
            if ts_results["last_access_time"] is not None
            else None
        )

        out.append(
            ChromeDownloadRecord(
                event_id=ev_id,
                start_timeline_entry_id=start_te_id,
                end_timeline_entry_id=end_te_id,
                last_access_timeline_entry_id=access_te_id,
                row_status=ChromeRowStatus.PARTIALLY_PARSED if re else ChromeRowStatus.PARSED,
                provenance=prov,
                download_id=raw_id,
                guid=_opt_str("downloads", "guid", rmap.get("guid"), locator, re) if "guid" in rmap else None,
                current_path=_opt_str("downloads", "current_path", rmap.get("current_path"), locator, re) if "current_path" in rmap else None,
                target_path=_opt_str("downloads", "target_path", rmap.get("target_path"), locator, re) if "target_path" in rmap else None,
                start_timestamp=ts_results["start_time"],
                end_timestamp=ts_results["end_time"],
                last_access_timestamp=ts_results["last_access_time"],
                received_bytes=_opt_int("downloads", "received_bytes", rmap.get("received_bytes"), locator, re) if "received_bytes" in rmap else None,
                total_bytes=_opt_int("downloads", "total_bytes", rmap.get("total_bytes"), locator, re) if "total_bytes" in rmap else None,
                state=_opt_int("downloads", "state", rmap.get("state"), locator, re) if "state" in rmap else None,
                danger_type=_opt_int("downloads", "danger_type", rmap.get("danger_type"), locator, re) if "danger_type" in rmap else None,
                interrupt_reason=_opt_int("downloads", "interrupt_reason", rmap.get("interrupt_reason"), locator, re) if "interrupt_reason" in rmap else None,
                hash_bytes=_opt_bytes("downloads", "hash", rmap.get("hash"), locator, re) if "hash" in rmap else None,
                opened=_opt_int("downloads", "opened", rmap.get("opened"), locator, re) if "opened" in rmap else None,
                transient=_opt_int("downloads", "transient", rmap.get("transient"), locator, re) if "transient" in rmap else None,
                referrer=_opt_str("downloads", "referrer", rmap.get("referrer"), locator, re) if "referrer" in rmap else None,
                site_url=_opt_str("downloads", "site_url", rmap.get("site_url"), locator, re) if "site_url" in rmap else None,
                tab_url=_opt_str("downloads", "tab_url", rmap.get("tab_url"), locator, re) if "tab_url" in rmap else None,
                tab_referrer_url=_opt_str("downloads", "tab_referrer_url", rmap.get("tab_referrer_url"), locator, re) if "tab_referrer_url" in rmap else None,
                http_method=_opt_str("downloads", "http_method", rmap.get("http_method"), locator, re) if "http_method" in rmap else None,
                by_ext_id=_opt_str("downloads", "by_ext_id", rmap.get("by_ext_id"), locator, re) if "by_ext_id" in rmap else None,
                by_ext_name=_opt_str("downloads", "by_ext_name", rmap.get("by_ext_name"), locator, re) if "by_ext_name" in rmap else None,
                etag=_opt_str("downloads", "etag", rmap.get("etag"), locator, re) if "etag" in rmap else None,
                last_modified=_opt_str("downloads", "last_modified", rmap.get("last_modified"), locator, re) if "last_modified" in rmap else None,
                mime_type=_opt_str("downloads", "mime_type", rmap.get("mime_type"), locator, re) if "mime_type" in rmap else None,
                original_mime_type=_opt_str("downloads", "original_mime_type", rmap.get("original_mime_type"), locator, re) if "original_mime_type" in rmap else None,
                url_chain=chain_by_download_id.get(raw_id, ()),
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
                warnings=rw,
                errors=re,
            )
        )
    return out, rejections, len(rows)


def _extract_keyword_search_terms(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
) -> tuple[list[ChromeKeywordSearchTermRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('keyword_search_terms')} "
        f"ORDER BY {_quote_sqlite_identifier('url_id')} ASC, {_quote_sqlite_identifier('keyword_id')} ASC"
    ).fetchall()
    out: list[ChromeKeywordSearchTermRecord] = []
    rejections: list[ChromeRowRejection] = []
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_kw = rmap["keyword_id"]
        raw_uid = rmap["url_id"]
        raw_term = rmap["term"]
        if (
            isinstance(raw_kw, bool)
            or not isinstance(raw_kw, int)
            or isinstance(raw_uid, bool)
            or not isinstance(raw_uid, int)
            or not isinstance(raw_term, str)
        ):
            rejections.append(
                ChromeRowRejection(
                    table_name="keyword_search_terms",
                    row_locator=f"sqlite:keyword_search_terms:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None,
                    error="Invalid required column in 'keyword_search_terms' (expected int keyword_id, int url_id, str term).",
                    source_artifact_id=art_id,
                )
            )
            continue

        locator = f"sqlite:keyword_search_terms:keyword_id={raw_kw}:url_id={raw_uid}:row_index={idx}"
        rw: list[str] = []
        re: list[str] = []
        norm_term = (
            _opt_str(
                "keyword_search_terms",
                "normalized_term",
                rmap.get("normalized_term"),
                locator,
                re,
            )
            if "normalized_term" in rmap
            else None
        )
        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="keyword_search_terms",
            row_pk=[raw_kw, raw_uid, idx],
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        out.append(
            ChromeKeywordSearchTermRecord(
                event_id=make_event_id(id_base),
                row_status=ChromeRowStatus.PARTIALLY_PARSED if re else ChromeRowStatus.PARSED,
                provenance=prov,
                keyword_id=raw_kw,
                url_id=raw_uid,
                term=raw_term,
                normalized_term=norm_term,
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
                warnings=rw,
                errors=re,
            )
        )
    return out, rejections, len(rows)


def _extract_visit_sources(
    conn: sqlite3.Connection,
    schema: ChromeTableSchema,
    schema_digest: str,
    prov_template: Mapping[str, Any],
) -> tuple[list[ChromeVisitSourceRecord], list[ChromeRowRejection], int]:
    col_select = ", ".join(_quote_sqlite_identifier(c) for c in schema.present_column_names)
    rows = conn.execute(
        f"SELECT {col_select} FROM {_quote_sqlite_identifier('visit_source')} ORDER BY {_quote_sqlite_identifier('id')} ASC"
    ).fetchall()
    out: list[ChromeVisitSourceRecord] = []
    rejections: list[ChromeRowRejection] = []
    seen_ids: set[int] = set()
    art_id = prov_template["source_artifact_id"]

    for idx, vals in enumerate(rows):
        rmap = dict(zip(schema.present_column_names, vals))
        raw_id = rmap["id"]
        raw_src = rmap["source"]
        if (
            isinstance(raw_id, bool)
            or not isinstance(raw_id, int)
            or isinstance(raw_src, bool)
            or not isinstance(raw_src, int)
        ):
            rejections.append(
                ChromeRowRejection(
                    table_name="visit_source",
                    row_locator=f"sqlite:visit_source:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=None if raw_id is None else str(raw_id),
                    error="Invalid required column in 'visit_source' (expected int id, int source).",
                    source_artifact_id=art_id,
                )
            )
            continue
        if raw_id in seen_ids:
            rejections.append(
                ChromeRowRejection(
                    table_name="visit_source",
                    row_locator=f"sqlite:visit_source:id={raw_id}:row_index={idx}",
                    row_index=idx,
                    raw_primary_key_repr=str(raw_id),
                    error=f"Duplicate 'visit_source.id'={raw_id}.",
                    source_artifact_id=art_id,
                )
            )
            continue
        seen_ids.add(raw_id)

        locator = f"sqlite:visit_source:id={raw_id}"
        raw_pairs = _normalize_raw_pairs(rmap.items())
        extra_pairs = _normalize_raw_pairs(
            (k, v) for k, v in rmap.items() if k in schema.unknown_columns
        )
        prov = _build_provenance(
            template=prov_template,
            table_name="visit_source",
            row_pk=raw_id,
            row_locator=locator,
            schema_digest=schema_digest,
        )
        id_base = _row_id_payload(prov=prov, raw_pairs=raw_pairs)
        out.append(
            ChromeVisitSourceRecord(
                event_id=make_event_id(id_base),
                row_status=ChromeRowStatus.PARSED,
                provenance=prov,
                visit_id=raw_id,
                raw_source=raw_src,
                raw_columns=raw_pairs,
                extra_raw_columns=extra_pairs,
            )
        )
    return out, rejections, len(rows)


def _check_relational_integrity(
    *,
    urls: Sequence[ChromeUrlRecord],
    visits: Sequence[ChromeVisitRecord],
    downloads: Sequence[ChromeDownloadRecord],
    chains: Sequence[ChromeDownloadUrlChainRecord],
    search_terms: Sequence[ChromeKeywordSearchTermRecord],
    visit_sources: Sequence[ChromeVisitSourceRecord],
    schema_summary: ChromeSchemaSummary,
) -> list[str]:
    """Emit relational warnings without discarding or altering orphaned/cyclic rows."""
    rel_warnings: list[str] = []
    url_ids = {u.url_id for u in urls}
    visit_ids = {v.visit_id for v in visits}
    visit_by_id = {v.visit_id: v for v in visits}
    download_ids = {d.download_id for d in downloads}
    chain_download_ids = {c.download_id for c in chains}

    for v in visits:
        if v.url_id not in url_ids:
            rel_warnings.append(
                f"[{v.provenance.row_locator}] Orphan url reference: visits.url={v.url_id} not in urls.id."
            )
        if v.from_visit is not None and v.from_visit != 0:
            if v.from_visit == v.visit_id:
                rel_warnings.append(
                    f"[{v.provenance.row_locator}] Self-referential from_visit={v.from_visit}."
                )
            elif v.from_visit not in visit_ids:
                rel_warnings.append(
                    f"[{v.provenance.row_locator}] Orphan referrer reference: from_visit={v.from_visit} not in visits.id."
                )
        if v.opener_visit is not None and v.opener_visit != 0:
            if v.opener_visit == v.visit_id:
                rel_warnings.append(
                    f"[{v.provenance.row_locator}] Self-referential opener_visit={v.opener_visit}."
                )
            elif v.opener_visit not in visit_ids:
                rel_warnings.append(
                    f"[{v.provenance.row_locator}] Orphan opener reference: opener_visit={v.opener_visit} not in visits.id."
                )

    # Detect multi-node cycles in from_visit safely.
    globally_checked: set[int] = set()
    for start_id in sorted(visit_by_id):
        if start_id in globally_checked:
            continue
        path_seen: set[int] = set()
        curr: int | None = start_id
        while curr is not None and curr != 0 and curr in visit_by_id and curr not in globally_checked:
            if curr in path_seen:
                rel_warnings.append(
                    f"[sqlite:visits:id={curr}] Cycle detected in visits.from_visit reference chain."
                )
                break
            path_seen.add(curr)
            nxt = visit_by_id[curr].from_visit
            if nxt == curr:
                break
            curr = nxt
        globally_checked.update(path_seen)

    for d in downloads:
        if "downloads_url_chains" not in schema_summary.present_known_tables:
            rel_warnings.append(
                f"[{d.provenance.row_locator}] Download URL chain unavailable: table 'downloads_url_chains' absent."
            )
        elif d.download_id not in chain_download_ids:
            rel_warnings.append(
                f"[{d.provenance.row_locator}] Download has no matching rows in 'downloads_url_chains'."
            )

    for c in chains:
        if c.download_id not in download_ids:
            rel_warnings.append(
                f"[{c.provenance.row_locator}] Orphan download chain record: download_id={c.download_id} not in downloads.id."
            )

    for ks in search_terms:
        if ks.url_id not in url_ids:
            rel_warnings.append(
                f"[{ks.provenance.row_locator}] Orphan search-term reference: url_id={ks.url_id} not in urls.id."
            )

    for vs in visit_sources:
        if vs.visit_id not in visit_ids:
            rel_warnings.append(
                f"[{vs.provenance.row_locator}] Orphan visit_source reference: id={vs.visit_id} not in visits.id."
            )

    return rel_warnings


def _validate_view_and_registry(
    view: SqliteViewPreparation,
    registry: EvidenceRegistry | None,
) -> tuple[EvidenceIntegrityStatus | None, str | None, str | None, str | None]:
    if not isinstance(view, SqliteViewPreparation):
        raise TypeError(
            "parse_android_chrome_history_view requires a prepared WP4.2 SqliteViewPreparation, "
            f"not {type(view).__name__}."
        )
    validate_identifier(view.source_main_artifact_id, expected_prefix="art_")
    validate_sha256_digest(view.source_main_sha256, field_name="source_main_sha256")
    if view.view_kind not in ("main_baseline", "wal_aware"):
        raise ValueError(f"Unsupported view_kind: {view.view_kind!r}")
    if (view.view_kind == "main_baseline") != view.excludes_sidecars:
        raise ValueError("SqliteViewPreparation.excludes_sidecars conflicts with view_kind.")

    if registry is None:
        return None, None, None, None

    try:
        main_art = registry.get_artifact(view.source_main_artifact_id)
    except KeyError as exc:
        return EvidenceIntegrityStatus.FAILED, None, None, f"Main Artifact not found in registry: {exc}"

    if main_art.sha256_digest != view.source_main_sha256:
        return EvidenceIntegrityStatus.FAILED, None, None, "Main Artifact digest mismatch."
    if main_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
        return main_art.integrity_status, None, None, f"Main Artifact integrity_status is {main_art.integrity_status.value}."

    exp_wal: str | None = None
    exp_shm: str | None = None
    if not view.excludes_sidecars:
        if view.source_wal_artifact_id is not None:
            try:
                wal_art = registry.get_artifact(view.source_wal_artifact_id)
            except KeyError as exc:
                return EvidenceIntegrityStatus.FAILED, None, None, f"WAL Artifact missing from registry: {exc}"
            if wal_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
                return wal_art.integrity_status, None, None, f"WAL Artifact integrity_status is {wal_art.integrity_status.value}."
            exp_wal = wal_art.sha256_digest
        if view.source_shm_artifact_id is not None:
            try:
                shm_art = registry.get_artifact(view.source_shm_artifact_id)
            except KeyError as exc:
                return EvidenceIntegrityStatus.FAILED, None, None, f"SHM Artifact missing from registry: {exc}"
            if shm_art.integrity_status != EvidenceIntegrityStatus.VERIFIED:
                return shm_art.integrity_status, None, None, f"SHM Artifact integrity_status is {shm_art.integrity_status.value}."
            exp_shm = shm_art.sha256_digest
    return None, exp_wal, exp_shm, None


def _fail_chrome_result(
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
    schema_summary: ChromeSchemaSummary | None = None,
    user_id: int | None = None,
) -> ChromeParseResult:
    completed_utc = datetime.now(timezone.utc)
    input_ids = [
        i
        for i in (
            view.source_main_artifact_id,
            view.source_wal_artifact_id,
            view.source_shm_artifact_id,
        )
        if i is not None
    ]
    audit = build_operation_audit_record(
        operation_type="parse_android_chrome_history",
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
            "parser_name": CHROME_PARSER_NAME,
            "parser_version": CHROME_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "schema_digest": schema_summary.schema_digest if schema_summary is not None else None,
            "user_id": user_id,
        },
    )
    return ChromeParseResult(
        outcome=outcome,
        parser_name=CHROME_PARSER_NAME,
        parser_version=CHROME_PARSER_VERSION,
        evidence_view_kind=view.view_kind,
        source_artifact_id=view.source_main_artifact_id,
        source_db_sha256=view.source_main_sha256,
        integrity_status=integrity_status,
        sqlite_version=sqlite3.sqlite_version,
        uri_used=uri_used,
        open_parameters=(("mode", "ro"),),
        database_list=tuple(database_list),
        journal_mode=journal_mode,
        schema_summary=schema_summary,
        urls=(),
        visits=(),
        downloads=(),
        download_url_chains=(),
        keyword_search_terms=(),
        visit_sources=(),
        rejections=(),
        rows_discovered_by_table=(),
        rows_parsed_by_table=(),
        rows_partially_parsed=0,
        rows_rejected=0,
        relationship_warnings=(),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


def parse_android_chrome_history_view(
    view: SqliteViewPreparation,
    *,
    registry: EvidenceRegistry | None = None,
    user_id: int | None = None,
    zero_policy: ZeroTimestampPolicy = ZeroTimestampPolicy.UNINTERPRETED,
    sub_microsecond_policy: SubMicrosecondPolicy = SubMicrosecondPolicy.REJECT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ChromeParseResult:
    """Parse Android Chrome ``History`` database from a verified WP4.2 SQLite view."""
    reg_bad_status, exp_wal_sha, exp_shm_sha, reg_err = _validate_view_and_registry(view, registry)
    if not isinstance(zero_policy, ZeroTimestampPolicy):
        raise TypeError("zero_policy must be a ZeroTimestampPolicy.")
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
            "Chromium History database records do not prove physical human interaction (clicks, typing, or download initiation).",
            "Chromium WebKit epoch conversion (1601-01-01T00:00:00Z) does not adjust for device clock manipulation.",
            "Downloads records do not prove local file existence, completion, or integrity.",
            "Synchronized visit metadata (is_known_to_sync / visit_source) may reflect other signed-in devices rather than local browsing.",
            "Missing History rows or optional tables do not prove browsing did not occur.",
        ]
    )

    if reg_bad_status is not None:
        outcome = (
            OperationOutcome.UNVERIFIED
            if reg_bad_status == EvidenceIntegrityStatus.UNVERIFIED
            else OperationOutcome.FAILED
        )
        return _fail_chrome_result(
            outcome=outcome,
            integrity_status=reg_bad_status,
            view=view,
            started_utc=started_utc,
            errors=[reg_err or "EvidenceRegistry verification rejected view."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )

    main_integrity = build_integrity_record(
        view.main_db_path, expected_digest=view.source_main_sha256, chunk_size=chunk_size
    )
    if main_integrity.status == EvidenceIntegrityStatus.UNVERIFIED:
        return _fail_chrome_result(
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
        return _fail_chrome_result(
            outcome=OperationOutcome.FAILED,
            integrity_status=main_integrity.status,
            view=view,
            started_utc=started_utc,
            errors=[main_integrity.error or "View main DB integrity verification failed."],
            warnings=warnings,
            limitations=limitations,
            user_id=user_id,
        )

    pre_snapshots: dict[str, FileMetadataSnapshot] = {}
    if main_integrity.post_stat is not None:
        pre_snapshots["main"] = main_integrity.post_stat

    wal_sha_disp: str | None = None
    shm_sha_disp: str | None = None
    if not view.excludes_sidecars:
        for role, sc_path, exp_sha in (
            ("wal", view.wal_path, exp_wal_sha),
            ("shm", view.shm_path, exp_shm_sha),
        ):
            if sc_path is None:
                continue
            if exp_sha is not None:
                sc_rec = build_integrity_record(sc_path, expected_digest=exp_sha, chunk_size=chunk_size)
                if sc_rec.status != EvidenceIntegrityStatus.VERIFIED:
                    out_s = (
                        OperationOutcome.UNVERIFIED
                        if sc_rec.status == EvidenceIntegrityStatus.UNVERIFIED
                        else OperationOutcome.FAILED
                    )
                    return _fail_chrome_result(
                        outcome=out_s,
                        integrity_status=sc_rec.status,
                        view=view,
                        started_utc=started_utc,
                        errors=[sc_rec.error or f"View {role} sidecar verification failed."],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                if sc_rec.post_stat is not None:
                    pre_snapshots[role] = sc_rec.post_stat
                if role == "wal":
                    wal_sha_disp = sc_rec.sha256_digest
                else:
                    shm_sha_disp = sc_rec.sha256_digest
            else:
                try:
                    pre_s = capture_file_metadata(sc_path)
                    sc_sha = calculate_sha256(sc_path, chunk_size=chunk_size)
                    post_s = capture_file_metadata(sc_path)
                except (OSError, PathSafetyError) as exc:
                    return _fail_chrome_result(
                        outcome=OperationOutcome.FAILED,
                        integrity_status=EvidenceIntegrityStatus.FAILED,
                        view=view,
                        started_utc=started_utc,
                        errors=[f"View {role} sidecar inaccessible: {exc}"],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                if pre_s.stability_key() != post_s.stability_key():
                    return _fail_chrome_result(
                        outcome=OperationOutcome.UNVERIFIED,
                        integrity_status=EvidenceIntegrityStatus.UNVERIFIED,
                        view=view,
                        started_utc=started_utc,
                        errors=[f"View {role} sidecar changed metadata during verification."],
                        warnings=warnings,
                        limitations=limitations,
                        user_id=user_id,
                    )
                pre_snapshots[role] = post_s
                if role == "wal":
                    wal_sha_disp = sc_sha
                else:
                    shm_sha_disp = sc_sha

    if view.excludes_sidecars or view.wal_path is None:
        row_origin = StorageOrigin.SQLITE_MAIN
    else:
        row_origin = StorageOrigin.UNKNOWN
        limitations.append(
            "WAL-aware SQLite query merges main pages and committed WAL frames without per-row frame origin attribution; StorageOrigin is UNKNOWN."
        )

    database_list: list[tuple[int, str, str]] = []
    journal_mode: str | None = None
    schema_summary: ChromeSchemaSummary | None = None
    urls: list[ChromeUrlRecord] = []
    visits: list[ChromeVisitRecord] = []
    downloads: list[ChromeDownloadRecord] = []
    chains: list[ChromeDownloadUrlChainRecord] = []
    search_terms: list[ChromeKeywordSearchTermRecord] = []
    visit_sources: list[ChromeVisitSourceRecord] = []
    rejections: list[ChromeRowRejection] = []
    discovered_counts: dict[str, int] = {}
    parsed_counts: dict[str, int] = {}
    uri_used = ""

    with tempfile.TemporaryDirectory(prefix="chrono_chrome_parse_") as disp_dir:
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
                    if wal_sha_disp is not None and calculate_sha256(disp_wal, chunk_size=chunk_size) != wal_sha_disp:
                        raise ValueError("Disposable WAL copy SHA-256 mismatch.")
                if view.shm_path is not None:
                    disp_shm = disp_root / Path(view.shm_path).name
                    shutil.copyfile(view.shm_path, disp_shm)
                    if shm_sha_disp is not None and calculate_sha256(disp_shm, chunk_size=chunk_size) != shm_sha_disp:
                        raise ValueError("Disposable SHM copy SHA-256 mismatch.")
        except (OSError, PathSafetyError, ValueError) as exc:
            return _fail_chrome_result(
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
            database_list = [
                (int(r[0]), str(r[1]), str(r[2]))
                for r in conn.execute("PRAGMA database_list").fetchall()
            ]
            jm_row = conn.execute("PRAGMA journal_mode").fetchone()
            journal_mode = str(jm_row[0]) if jm_row is not None else None

            schema_summary, schema_w, schema_e, disabled_tables = inspect_chrome_schema(conn)
            warnings.extend(schema_w)
            errors.extend(schema_e)

            required_ok = (
                schema_summary is not None
                and not schema_summary.missing_required_tables
                and "urls" not in disabled_tables
                and "visits" not in disabled_tables
            )

            if required_ok and schema_summary is not None:
                schema_map = dict(schema_summary.tables)
                prov_template = {
                    "source_artifact_id": view.source_main_artifact_id,
                    "source_db_sha256": view.source_main_sha256,
                    "evidence_view_kind": view.view_kind,
                    "view_main_db_path": view.main_db_path,
                    "excludes_sidecars": view.excludes_sidecars,
                    "source_wal_artifact_id": view.source_wal_artifact_id,
                    "source_shm_artifact_id": view.source_shm_artifact_id,
                    "storage_origin": row_origin,
                    "user_id": user_id,
                }

                urls, url_rej, url_disc = _extract_urls(
                    conn, schema_map["urls"], schema_summary.schema_digest, prov_template, zero_policy, sub_microsecond_policy
                )
                discovered_counts["urls"] = url_disc
                parsed_counts["urls"] = len(urls)
                rejections.extend(url_rej)

                visits, vis_rej, vis_disc = _extract_visits(
                    conn, schema_map["visits"], schema_summary.schema_digest, prov_template, zero_policy, sub_microsecond_policy
                )
                discovered_counts["visits"] = vis_disc
                parsed_counts["visits"] = len(visits)
                rejections.extend(vis_rej)

                chain_by_dl: dict[int, list[str]] = {}
                if "downloads_url_chains" in schema_map and "downloads_url_chains" not in disabled_tables:
                    chains, ch_rej, ch_disc = _extract_download_url_chains(
                        conn, schema_map["downloads_url_chains"], schema_summary.schema_digest, prov_template
                    )
                    discovered_counts["downloads_url_chains"] = ch_disc
                    parsed_counts["downloads_url_chains"] = len(chains)
                    rejections.extend(ch_rej)
                    for ch in chains:
                        chain_by_dl.setdefault(ch.download_id, []).append(ch.url)

                if "downloads" in schema_map and "downloads" not in disabled_tables:
                    frozen_chains = {k: tuple(v) for k, v in chain_by_dl.items()}
                    downloads, dl_rej, dl_disc = _extract_downloads(
                        conn,
                        schema_map["downloads"],
                        schema_summary.schema_digest,
                        prov_template,
                        frozen_chains,
                        zero_policy,
                        sub_microsecond_policy,
                    )
                    discovered_counts["downloads"] = dl_disc
                    parsed_counts["downloads"] = len(downloads)
                    rejections.extend(dl_rej)

                if "keyword_search_terms" in schema_map and "keyword_search_terms" not in disabled_tables:
                    search_terms, ks_rej, ks_disc = _extract_keyword_search_terms(
                        conn, schema_map["keyword_search_terms"], schema_summary.schema_digest, prov_template
                    )
                    discovered_counts["keyword_search_terms"] = ks_disc
                    parsed_counts["keyword_search_terms"] = len(search_terms)
                    rejections.extend(ks_rej)

                if "visit_source" in schema_map and "visit_source" not in disabled_tables:
                    visit_sources, vs_rej, vs_disc = _extract_visit_sources(
                        conn, schema_map["visit_source"], schema_summary.schema_digest, prov_template
                    )
                    discovered_counts["visit_source"] = vs_disc
                    parsed_counts["visit_source"] = len(visit_sources)
                    rejections.extend(vs_rej)

        except sqlite3.Error as exc:
            errors.append(f"SQLite read-only Chrome History inspection/query failed: {exc}")
        finally:
            if conn is not None:
                conn.close()

    # Check post-parse metadata stability on preserved view files
    view_stable = True
    for role, fp in (
        ("main", view.main_db_path),
        ("wal", None if view.excludes_sidecars else view.wal_path),
        ("shm", None if view.excludes_sidecars else view.shm_path),
    ):
        if fp is not None and role in pre_snapshots:
            try:
                post_s = capture_file_metadata(fp)
                if post_s.stability_key() != pre_snapshots[role].stability_key():
                    view_stable = False
                    errors.append(f"Prepared view {role} file changed metadata during parsing.")
            except (OSError, PathSafetyError) as exc:
                view_stable = False
                errors.append(f"Prepared view {role} post-parse verification failed: {exc}")

    for rej in rejections:
        errors.append(f"[{rej.row_locator}] {rej.error}")

    rel_warnings: list[str] = []
    if schema_summary is not None:
        rel_warnings = _check_relational_integrity(
            urls=urls,
            visits=visits,
            downloads=downloads,
            chains=chains,
            search_terms=search_terms,
            visit_sources=visit_sources,
            schema_summary=schema_summary,
        )
        warnings.extend(rel_warnings)

    all_extracted: tuple[Sequence[Any], ...] = (
        urls,
        visits,
        downloads,
        chains,
        search_terms,
        visit_sources,
    )
    for group in all_extracted:
        for rec in group:
            warnings.extend(rec.warnings)
            errors.extend(rec.errors)
    rows_partial = sum(
        1
        for group in all_extracted
        for rec in group
        if rec.row_status == ChromeRowStatus.PARTIALLY_PARSED
    )
    rows_rejected = len(rejections)
    total_discovered = sum(discovered_counts.values())
    total_extracted = sum(len(g) for g in all_extracted)

    # Aggregate row-level warnings cleanly while preserving per-row diagnostics without leaking URLs/terms
    final_integrity = main_integrity.status
    req_schema_failed = (
        schema_summary is None
        or bool(schema_summary.missing_required_tables)
        or any(
            t in ("urls", "visits") and bool(s.missing_required_columns)
            for t, s in schema_summary.tables
        )
    )
    if not view_stable:
        final_integrity = EvidenceIntegrityStatus.UNVERIFIED
        outcome = OperationOutcome.UNVERIFIED
    elif req_schema_failed:
        outcome = OperationOutcome.FAILED
    elif errors and total_extracted == 0 and (total_discovered > 0 or not discovered_counts):
        outcome = OperationOutcome.FAILED
    elif rows_partial > 0 or rows_rejected > 0 or errors:
        outcome = OperationOutcome.PARTIAL
    else:
        outcome = OperationOutcome.SUCCESS

    discovered_sorted = tuple(sorted(discovered_counts.items()))
    parsed_sorted = tuple(sorted(parsed_counts.items()))
    completed_utc = datetime.now(timezone.utc)
    input_ids = [
        i
        for i in (
            view.source_main_artifact_id,
            view.source_wal_artifact_id,
            view.source_shm_artifact_id,
        )
        if i is not None
    ]
    audit = build_operation_audit_record(
        operation_type="parse_android_chrome_history",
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
            "parser_name": CHROME_PARSER_NAME,
            "parser_version": CHROME_PARSER_VERSION,
            "view_kind": view.view_kind,
            "excludes_sidecars": view.excludes_sidecars,
            "schema_digest": schema_summary.schema_digest if schema_summary is not None else None,
            "detected_tables": list(schema_summary.present_known_tables) if schema_summary is not None else [],
            "user_id": user_id,
            "rows_discovered_by_table": [[k, v] for k, v in discovered_sorted],
            "rows_parsed_by_table": [[k, v] for k, v in parsed_sorted],
            "rows_partially_parsed": rows_partial,
            "rows_rejected": rows_rejected,
            "relationship_warnings_count": len(rel_warnings),
            "warnings_count": len(warnings),
        },
    )

    return ChromeParseResult(
        outcome=outcome,
        parser_name=CHROME_PARSER_NAME,
        parser_version=CHROME_PARSER_VERSION,
        evidence_view_kind=view.view_kind,
        source_artifact_id=view.source_main_artifact_id,
        source_db_sha256=view.source_main_sha256,
        integrity_status=final_integrity,
        sqlite_version=sqlite3.sqlite_version,
        uri_used=uri_used,
        open_parameters=(("mode", "ro"),),
        database_list=tuple(database_list),
        journal_mode=journal_mode,
        schema_summary=schema_summary,
        urls=tuple(urls),
        visits=tuple(visits),
        downloads=tuple(downloads),
        download_url_chains=tuple(chains),
        keyword_search_terms=tuple(search_terms),
        visit_sources=tuple(visit_sources),
        rejections=tuple(rejections),
        rows_discovered_by_table=discovered_sorted,
        rows_parsed_by_table=parsed_sorted,
        rows_partially_parsed=rows_partial,
        rows_rejected=rows_rejected,
        relationship_warnings=tuple(rel_warnings),
        warnings=tuple(warnings),
        errors=tuple(errors),
        limitations=tuple(sorted(set(limitations))),
        audit_record=audit,
    )


__all__ = [
    "ALL_KNOWN_CHROME_TABLES",
    "CHROME_PARSER_NAME",
    "CHROME_PARSER_VERSION",
    "CHROME_TABLE_OPTIONAL_COLUMNS",
    "CHROME_TABLE_REQUIRED_COLUMNS",
    "CHROMIUM_TRANSITION_CORE_LABELS",
    "CHROMIUM_TRANSITION_QUALIFIER_FLAGS",
    "ChromeColumnSchema",
    "ChromeDownloadRecord",
    "ChromeDownloadUrlChainRecord",
    "ChromeDurationValue",
    "ChromeKeywordSearchTermRecord",
    "ChromeParseResult",
    "ChromeProvenance",
    "ChromeRowRejection",
    "ChromeRowStatus",
    "ChromeSchemaSummary",
    "ChromeTableSchema",
    "ChromeTransitionInfo",
    "ChromeUrlRecord",
    "ChromeVisitRecord",
    "ChromeVisitSourceRecord",
    "OPTIONAL_CHROME_TABLES",
    "REQUIRED_CHROME_TABLES",
    "WEBKIT_TO_UNIX_OFFSET_MICROSECONDS",
    "WEBKIT_TO_UNIX_OFFSET_SECONDS",
    "decode_chrome_transition",
    "inspect_chrome_schema",
    "parse_android_chrome_history_view",
]
