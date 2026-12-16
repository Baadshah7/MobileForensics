"""Python 3.10-compatible enumerations for ChronoForensics shared contracts.

Only foundational enumerations supported by verified project decisions, the
WP4.1 scope, and the six critical audit patches (CRIT-01..CRIT-06) are defined
here. Domain-specific taxonomies whose original WP2/WP3 specifications are
unavailable (e.g., the 10 contradiction categories, 14 correlation rules, 17
competing hypothesis templates, and BFU/AFU classification states) are
intentionally omitted and deferred.
"""

from enum import Enum


class TimestampInterpretationStatus(str, Enum):
    """Interpretation state of a raw timestamp value.

    Assumptions:
        - NULL (database/source null) and numeric zero are distinct and must
          never be silently mapped to Unix epoch.
        - Numeric zero is classified as ZERO_SENTINEL only when explicitly
          authorised by field/source interpretation context; otherwise it
          remains UNINTERPRETED.
        - Unknown units, unknown epochs, or unparseable/non-finite values
          remain UNINTERPRETED.
    """

    VALID_NUMERIC = "VALID_NUMERIC"
    NULL = "NULL"
    ZERO_SENTINEL = "ZERO_SENTINEL"
    UNINTERPRETED = "UNINTERPRETED"


class ZeroTimestampPolicy(str, Enum):
    """Explicit interpretation policy for numeric zero raw timestamps (0, 0.0, '0').

    Avoids universally assuming zero is a sentinel across all Android artefact
    families and fields.
    """

    UNINTERPRETED = "UNINTERPRETED"
    SENTINEL = "SENTINEL"
    VALID_EPOCH = "VALID_EPOCH"


class SubMicrosecondPolicy(str, Enum):
    """Explicit policy for timestamps with fractional sub-microsecond precision."""

    REJECT = "REJECT"
    ROUND_HALF_EVEN = "ROUND_HALF_EVEN"
    TRUNCATE = "TRUNCATE"


class TimestampUnit(str, Enum):
    """Explicitly known storage unit for a numeric timestamp."""

    SECONDS = "SECONDS"
    MILLISECONDS = "MILLISECONDS"
    MICROSECONDS = "MICROSECONDS"
    UNKNOWN = "UNKNOWN"


class TimestampEpoch(str, Enum):
    """Explicitly known reference epoch for timestamp normalization.

    Grounded in Phase 1 research (Unix epoch 1970-01-01T00:00:00Z and Chrome
    WebKit epoch 1601-01-01T00:00:00Z). Never inferred silently.
    """

    UNIX_1970 = "UNIX_1970"
    WEBKIT_1601 = "WEBKIT_1601"
    UNKNOWN = "UNKNOWN"


class EvidenceIntegrityStatus(str, Enum):
    """Minimal integrity and observation status for acquired evidence artefacts.

    Note:
        ABSENT_UNOBSERVED records that an expected file or sidecar was not
        observed; absence alone never establishes tampering.
    """

    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    FAILED = "FAILED"
    ABSENT_UNOBSERVED = "ABSENT_UNOBSERVED"


class StorageOrigin(str, Enum):
    """Storage origin classification supporting SQLite dual-view provenance.

    Grounded in CRIT-01 (isolated main DB vs. WAL-aware triad inspection) and
    CRIT-05 (`storage_origins_referenced` and `includes_non_committed_evidence`).
    """

    SQLITE_MAIN = "SQLITE_MAIN"
    SQLITE_WAL_COMMITTED = "SQLITE_WAL_COMMITTED"
    SQLITE_WAL_UNCOMMITTED = "SQLITE_WAL_UNCOMMITTED"
    SQLITE_SHM = "SQLITE_SHM"
    FILESYSTEM_ARTIFACT = "FILESYSTEM_ARTIFACT"
    UNKNOWN = "UNKNOWN"


class TemporalRelationshipType(str, Enum):
    """Foundational temporal relationship categories between two events.

    Temporal interval calculation logic is deferred to later work packages.
    """

    BEFORE = "BEFORE"
    AFTER = "AFTER"
    MEETS = "MEETS"
    OVERLAPS = "OVERLAPS"
    DURING = "DURING"
    CONTAINS = "CONTAINS"
    STARTS = "STARTS"
    FINISHES = "FINISHES"
    UNCERTAIN_ORDERING = "UNCERTAIN_ORDERING"


class MarkerObservationStatus(str, Enum):
    """Observation state for internal/optional system markers (CRIT-06).

    Missing markers (such as internal USER_UNLOCKED=28) must be represented as
    ABSENT_UNOBSERVED and must never be used alone to infer BFU state.
    """

    OBSERVED = "OBSERVED"
    ABSENT_UNOBSERVED = "ABSENT_UNOBSERVED"
    UNKNOWN = "UNKNOWN"


class ClockBaselineStatus(str, Enum):
    """Whether an absolute UTC baseline has been established for clock analysis.

    Grounded in CRIT-04: when baseline UTC is unverified, only relative clock
    behaviour may be reported.
    """

    VERIFIED_UTC = "VERIFIED_UTC"
    UNVERIFIED_RELATIVE_ONLY = "UNVERIFIED_RELATIVE_ONLY"
    UNKNOWN = "UNKNOWN"


__all__ = [
    "ClockBaselineStatus",
    "EvidenceIntegrityStatus",
    "MarkerObservationStatus",
    "StorageOrigin",
    "SubMicrosecondPolicy",
    "TemporalRelationshipType",
    "TimestampEpoch",
    "TimestampInterpretationStatus",
    "TimestampUnit",
    "ZeroTimestampPolicy",
]
