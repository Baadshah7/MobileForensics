# ChronoForensics — WP4.1: Shared Data Contracts

- **Package Version:** `0.1.0`
- **Python Target:** `3.10.10` (`>=3.10,<3.11`)
- **Implementation Status:** Finalized and verified for WP4.1 commit (`48 passed`).

---

## 1. Objective and Scope

WP4.1 establishes the foundational, deterministic, stdlib-only Python 3.10 data contracts shared across subsequent ChronoForensics modules.

- **Verified Requirements:** Provide immutable/validated enums, deterministic SHA-256 identifiers, raw-preserving timestamp normalization structures, foundational evidence/timeline/provenance/audit dataclasses, strict forensic safety guardrails, and deterministic JSON serialization.
- **Explicit Scope Boundary:** No WP4.2+ functionality is implemented here. SQLite/WAL acquisition logic, artefact parsers, clock-correction engines, temporal interval calculators, correlation rule evaluators, contradiction detectors, hypothesis eliminators, physical device validation, and universal Android behavioural claims are outside WP4.1.

---

## 2. Files Created

### Source Package (`src/chronoforensics/contracts/`)
- [`__init__.py`](../../src/chronoforensics/contracts/__init__.py) — Public package exports (`43` exported symbols).
- [`enums.py`](../../src/chronoforensics/contracts/enums.py) — Python 3.10-compatible `(str, Enum)` enumerations.
- [`identifiers.py`](../../src/chronoforensics/contracts/identifiers.py) — Context-independent canonical encoding and SHA-256 identifier generators.
- [`timestamps.py`](../../src/chronoforensics/contracts/timestamps.py) — Raw-preserving timestamp contracts, shared exact `Decimal` UTC conversion, and direct `TimestampRecord` semantic validation.
- [`models.py`](../../src/chronoforensics/contracts/models.py) — Frozen data contracts, generator-safe materialization, container/dataclass immutability guards, CRIT-04/CRIT-05/CRIT-06 invariants, and deterministic JSON serialization.

### Test Suite (`tests/contracts/`)
- [`__init__.py`](../../tests/contracts/__init__.py)
- [`test_enums.py`](../../tests/contracts/test_enums.py)
- [`test_identifiers.py`](../../tests/contracts/test_identifiers.py)
- [`test_timestamps.py`](../../tests/contracts/test_timestamps.py)
- [`test_models_and_safety.py`](../../tests/contracts/test_models_and_safety.py)

---

## 3. Model Descriptions

All data models are implemented as `@dataclass(frozen=True)` with structural and semantic validation in `__post_init__`:

| Model | Prefix | Classification | Summary |
| :--- | :--- | :--- | :--- |
| `Artifact` | `art_` | **Implementation Decision** (grounded in Phase 1 research + CRIT-01) | Records source logical name, 64-hex SHA-256 digest, byte size, `StorageOrigin`, `EvidenceIntegrityStatus`, optional `user_id`, sidecar `art_` links, and sorted/frozen acquisition metadata. |
| `TimelineEntry` | `te_` | **Implementation Decision** | Binds a `TimestampRecord`, matching `artifact_id`, `StorageOrigin`, and `record_locator` onto a timeline with optional `user_id`, `boot_session_id`, `clock_domain_id`, and frozen attributes. |
| `Event` | `ev_` | **Implementation Decision** | Normalized observed event linking non-empty `timeline_entry_ids` (`te_`) and `artifact_ids` (`art_`). `event_kind` is kept as an open string pending WP2/WP4.3 parser schemas. |
| `InferredEvent` | `inf_` | **Verified Requirement (CRIT-05)** | Rule-derived event enforcing `user_id`, `rule_version`, `includes_non_committed_evidence`, and deduplicated/sorted `storage_origins_referenced`. |
| `ClockAnchor` | `ca_` | **Verified Requirement (CRIT-04)** | Preserves `device_timestamp`, optional `reference_timestamp`, `ClockBaselineStatus`, `measured_jump_ms`, `jump_correction_ms` (requires `measured_jump_ms` and `jump_correction_ms == -measured_jump_ms`), `pre_existing_offset_ms` (permitted **only** when `baseline_status == ClockBaselineStatus.VERIFIED_UTC`; rejected under both `UNVERIFIED_RELATIVE_ONLY` and `UNKNOWN`), and `uncertainty_ms`. |
| `BootSession` | `bs_` | **Minimal Foundational / Partially Deferred (CRIT-06)** | Tracks monotonic bounds, `observed_user_ids`, `supporting_artifact_ids`, and `user_unlocked_marker_status` (defaulting to `ABSENT_UNOBSERVED`). BFU/AFU state classification rules are deferred. |
| `CorrelationRule` | *None* | **Minimal Metadata Header / Deferred** | Stores `rule_id`, `rule_version`, `name`, and `description` only; rule predicates/thresholds for the 14 WP3 rules are deferred. |
| `CorrelationResult` | *None* | **Minimal Foundational Header** | Records evaluation provenance (`rule_id`, `rule_version`, `user_id`, `includes_non_committed_evidence`, `storage_origins_referenced`) and emitted `inf_`/`cnt_` IDs. |
| `Contradiction` | `cnt_` | **Minimal Foundational / Partially Deferred (CRIT-05)** | Preserves `category` as an open string (10-category WP3 taxonomy deferred), mandatory CRIT-05 provenance, and conflicting event/artifact IDs. |
| `CompetingHypothesis` | *None* | **Minimal Foundational / Deferred** | Non-exclusive explanation container (`hypothesis_key`, `summary`, supporting/inconsistent event IDs, unresolved questions). The 17 WP3 templates and elimination rules are deferred. |
| `ForensicFinding` | `fnd_` | **Verified Requirement (CRIT-05)** | Aggregates findings with `user_id`, `rule_version`, deduplicated/sorted `rule_ids` and `rule_versions`, `includes_non_committed_evidence`, `storage_origins_referenced`, `contradiction_ids`, materialized `competing_hypotheses`, and `limitations`. |
| `TemporalRelationship` | *None* | **Verified Requirement** | Links two distinct `ev_`/`inf_` IDs via `TemporalRelationshipType` and enforces that `uncertainty_overlap_exists=True` cannot assert strict `BEFORE` or `AFTER`. |
| `AuditManifest` | *None* | **Implementation Decision** | Immutable manifest recording `manifest_version`, `case_id`, UTC `created_utc`, `tool_version`, materialized and sorted `Artifact` tuple, `hash_algorithm`, `examiner_notes`, and `limitations`. |

### Generator Input Handling
- `AuditManifest.artifacts` and `ForensicFinding.competing_hypotheses` materialize iterable inputs (including single-pass generators) into tuples **once** before type checking, sorting, and storing, preventing silent generator exhaustion. All other sequence/ID/origin/key-value normalizers likewise materialize iterables into concrete lists/tuples before validation and reject bare `str`/`bytes` arguments.

---

## 4. Enum Definitions

Implemented in [`enums.py`](../../src/chronoforensics/contracts/enums.py) using Python 3.10-compatible `class X(str, Enum)`:

- **`TimestampInterpretationStatus`** (`Verified Requirement`): `VALID_NUMERIC`, `NULL`, `ZERO_SENTINEL`, `UNINTERPRETED`.
- **`ZeroTimestampPolicy`** (`Implementation Decision`): `UNINTERPRETED` (default when sentinel semantics are unknown), `SENTINEL` (explicit sentinel authorisation), `VALID_EPOCH` (explicit epoch-zero authorisation).
- **`SubMicrosecondPolicy`** (`Implementation Decision`): `REJECT` (default; avoids silent precision loss), `ROUND_HALF_EVEN`, `TRUNCATE` (`ROUND_DOWN` toward zero).
- **`TimestampUnit`** (`Verified Requirement`): `SECONDS`, `MILLISECONDS`, `MICROSECONDS`, `UNKNOWN`.
- **`TimestampEpoch`** (`Implementation Decision`, grounded in `Chronoforensics Technical Research.docx` §5): `UNIX_1970`, `WEBKIT_1601`, `UNKNOWN`.
- **`EvidenceIntegrityStatus`** (`Implementation Decision`): `VERIFIED`, `UNVERIFIED`, `FAILED`, `ABSENT_UNOBSERVED`.
- **`StorageOrigin`** (`Implementation Decision`, grounded in CRIT-01 & CRIT-05): `SQLITE_MAIN`, `SQLITE_WAL_COMMITTED`, `SQLITE_WAL_UNCOMMITTED`, `SQLITE_SHM`, `FILESYSTEM_ARTIFACT`, `UNKNOWN`.
- **`TemporalRelationshipType`** (`Verified Requirement`): `BEFORE`, `AFTER`, `MEETS`, `OVERLAPS`, `DURING`, `CONTAINS`, `STARTS`, `FINISHES`, `UNCERTAIN_ORDERING`.
- **`MarkerObservationStatus`** (`Verified Requirement`, CRIT-06): `OBSERVED`, `ABSENT_UNOBSERVED`, `UNKNOWN`.
- **`ClockBaselineStatus`** (`Verified Requirement`, CRIT-04): `VERIFIED_UTC`, `UNVERIFIED_RELATIVE_ONLY`, `UNKNOWN`.

**Assumptions:** No speculative enums were introduced for unavailable WP2/WP3 taxonomies (contradiction categories, correlation rule IDs, notification action codes, or BFU/AFU lifecycle states).

---

## 5. Identifier Algorithm

Implemented in [`identifiers.py`](../../src/chronoforensics/contracts/identifiers.py):

1. **Allowed Prefixes (`ALLOWED_IDENTIFIER_PREFIXES`):** `art_`, `te_`, `ev_`, `bs_`, `ca_`, `inf_`, `cnt_`, `fnd_`.
2. **Type-Tagged Canonical AST (`_canonical_ast`):**
   - `None` → `["null"]`
   - `bool` (checked before `int`) → `["bool", value]`
   - `Enum` (checked before `str`) → `["enum", enum_cls.__module__, enum_cls.__qualname__, _canonical_ast(value.value)]` (distinct Enum classes with identical short names and values cannot collide)
   - `int` → `["int", str(value)]`
   - `float` (finite only) → `["float", repr(normalized)]`; `-0.0` and `0.0` both normalize to `0.0` as equivalent canonical numeric zero identities
   - `Decimal` (finite only) → context-independent canonicalization via `Decimal.as_tuple()`: all zero representations (`0`, `-0.00`, `0E+5`) normalize to `["decimal", 0, [], 0]`, and non-zero finite values strip leading/trailing zeros while adjusting the integer exponent (`["decimal", sign, digits, exp]`), ensuring identical identifiers regardless of ambient `decimal.getcontext().prec`
   - `str` → `["str", value]` (exact UTF-8 codepoints)
   - `bytes`/`bytearray` → `["bytes", hex_str]`
   - `datetime` (timezone-aware only; naive rejected) → `["datetime", value.isoformat()]`, preserving exact timezone-aware representation identity (equivalent UTC instants with distinct timezone offsets produce distinct WP4.1 identifiers)
   - `list`/`tuple` → `["seq", [...]]` (order preserved)
   - `set`/`frozenset` → `["set", [...]]` (elements sorted by canonical UTF-8 byte serialization)
   - `Mapping` → `["map", [[key_ast, val_ast], ...]]` (entries sorted by canonical UTF-8 byte serialization of `key_ast`)
3. **Domain Separation & Digest:** The payload is wrapped in `{"scheme": "chronoforensics-id-v1", "domain_prefix": prefix, "payload": payload}`, encoded as compact UTF-8 JSON (`separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`), hashed with `hashlib.sha256`, and formatted as `<prefix><64-char lowercase hex>`.
4. **Assumption / Non-Compatibility Note:** This scheme is a WP4.1 foundational design and does **not** claim compatibility with any unavailable original WP3 identifier algorithm.

---

## 6. Timestamp Representation and Interpretation

Implemented in [`timestamps.py`](../../src/chronoforensics/contracts/timestamps.py):

- **Preserved Fields on `TimestampRecord`:** `raw_value`, `raw_field_name`, `unit`, `epoch`, `source_artifact_id` (`art_`), `status`, `normalized_utc`, `zero_policy`, `display_timezone` (`TimezoneDisplayMetadata`), `uncertainty` (`TimestampUncertainty`), `clock_correction_applied`, `clock_correction_reference`, `interpretation_method`, `interpretation_note`, and `sub_microsecond_policy`.
- **Runtime Validation (`interpret_timestamp`):** Rejects non-`TimestampUnit`, non-`TimestampEpoch`, non-`ZeroTimestampPolicy`, non-`SubMicrosecondPolicy`, invalid `display_timezone`, invalid `uncertainty`, `bool` `raw_value`, and non-finite `float` (`NaN`/`Inf`) with explicit `TypeError`/`ValueError`. Uses an explicit `_EPOCH_ORIGINS` lookup table so invalid epochs can never fall through to WebKit conversion.
- **Direct Construction Semantic Validation (`TimestampRecord.__post_init__`):** Uses shared `_convert_decimal_to_utc()` logic so direct construction enforces the exact same semantics as `interpret_timestamp()`:
  - `VALID_NUMERIC` rejects non-numeric `raw_value`, `UNKNOWN` unit/epoch, missing/naive/non-UTC `normalized_utc`, inconsistent `zero_policy` on numeric zero, inconsistent `sub_microsecond_policy`, and any `normalized_utc` that does not match the exact conversion of `raw_value`.
  - `NULL` requires `raw_value is None` and `normalized_utc is None`.
  - `ZERO_SENTINEL` requires numeric zero `raw_value`, `zero_policy == ZeroTimestampPolicy.SENTINEL`, and `normalized_utc is None`.
  - `UNINTERPRETED` rejects `raw_value is None` and requires `normalized_utc is None`.
- **Zero & Precision Rules:**
  - `None` → `NULL`.
  - Numeric `0`, `0.0`, `"0"` (including `"0.00"`) obeys `zero_policy`: `UNINTERPRETED` (default), `SENTINEL` (`ZERO_SENTINEL`), or `VALID_EPOCH` (`VALID_NUMERIC` at epoch origin only when `unit` and `epoch` are known).
  - Non-numeric strings or overflow/underflow (`DecimalException` / `OverflowError`, including large/tiny scientific notation) → `UNINTERPRETED` with `raw_value` preserved.
  - Non-zero finite numeric conversion runs inside an isolated `Decimal` `localcontext` (`prec >= 64`) scaled to microseconds (`1_000_000` for `SECONDS`, `1_000` for `MILLISECONDS`, `1` for `MICROSECONDS`). Sub-microsecond remainders obey `sub_microsecond_policy`:
    - `REJECT` (default): preserved as `UNINTERPRETED` (`normalized_utc=None`) to avoid silent precision loss.
    - `ROUND_HALF_EVEN`: rounds half-even (`ROUND_HALF_EVEN`) to the nearest microsecond (halfway ties round to even microsecond for both positive and negative values).
    - `TRUNCATE`: truncates toward zero (`ROUND_DOWN`) for both positive and negative values.
  - Microseconds map via `divmod(total_us, 1_000_000)` and `timedelta` to `1970-01-01T00:00:00Z` (`UNIX_1970`) or `1601-01-01T00:00:00Z` (`WEBKIT_1601`).
- **Separation of Concerns:** `display_timezone` (`TimezoneDisplayMetadata`) records display/civil timezone metadata independently of `clock_correction_applied` (defaults to `False` and never mutates `normalized_utc` implicitly).

---

## 7. Provenance Requirements

Enforced across `InferredEvent`, `CorrelationResult`, `Contradiction`, and `ForensicFinding` via shared validator `_validate_provenance_fields`:

- Required fields: `user_id` (`int | None`, `>= 0`), `rule_version` (non-empty `str`), `includes_non_committed_evidence` (`bool` — exact field name per CRIT-05), and `storage_origins_referenced` (non-empty `tuple[StorageOrigin, ...]`, deduplicated and sorted by `origin.value`).
- Multi-rule aggregation on `ForensicFinding`: `rule_ids` and `rule_versions` are deduplicated and sorted lexicographically, and `rule_version` must be present in `rule_versions`.
- Consistency invariant: whenever `StorageOrigin.SQLITE_WAL_UNCOMMITTED` appears in `storage_origins_referenced`, `includes_non_committed_evidence` must be `True`. Committed-only findings preserve `includes_non_committed_evidence=False`.

---

## 8. Serialization and Deep Immutability Design

Implemented via `_freeze_value()`, `_assert_deeply_immutable()`, `to_serializable()`, and `to_json()` in [`models.py`](../../src/chronoforensics/contracts/models.py):

- Standard-library `json.dumps(..., ensure_ascii=False, allow_nan=False, indent=2)` — zero external dependencies (Pydantic not used).
- Dataclasses serialize in stable field-declaration order (`dataclasses.fields(obj)`).
- **Immutability Enforcement Scope:** Metadata inputs to `Artifact.acquisition_metadata`, `TimelineEntry.attributes`, and `Event.attributes` reject duplicate keys and recursively freeze `list`→`tuple`, `set`→`frozenset`, `bytearray`→`bytes`, and `Mapping`→`MappingProxyType`. Mutable (non-frozen) dataclass instances, frozen dataclasses containing mutable containers (directly or nested inside tuples/frozensets/mappings), and unsupported arbitrary objects are rejected with `TypeError`. Immutability is enforced specifically for these supported contract types rather than claiming universal deep immutability for arbitrary Python objects.
- Enums serialize to string `.value`, `datetime` to UTC ISO-8601, `Decimal` to exact string, `None` to JSON `null`, `bytes` to lowercase hex, `Mapping` sorted by key (raising `ValueError` on `str(k)` key collisions), and `set`/`frozenset` sorted via canonical encoding.
- Arbitrary runtime objects raise `TypeError` instead of falling back to `repr()` memory addresses.
- **Limitation:** Formal JSON Schema documents and a JSON Schema validator are deferred to a later work package; no full JSON Schema validation is claimed here.

---

## 9. Forensic Safety Constraints

- `PROHIBITED_FORENSIC_FIELDS = {"authenticity_score", "confidence_score", "tampering_probability", "human_operator_id"}` is enforced and verified absent across all 13 models by unit test.
- Missing markers (`BootSession.user_unlocked_marker_status`) default to `MarkerObservationStatus.ABSENT_UNOBSERVED` (CRIT-06) and never infer BFU state.
- Missing artefacts (`EvidenceIntegrityStatus.ABSENT_UNOBSERVED`) never assert tampering.
- `TemporalRelationship` forbids strict `BEFORE`/`AFTER` when `uncertainty_overlap_exists=True`.
- Raw timestamp values are never overwritten, and timezone metadata never triggers clock correction.

---

## 10. Explicit Limitations Caused by Missing WP2/WP3 Source Documents

Because **WP3 v1.0.0**, **WP2 Android Evidence Validation v1.0.1**, and the **WP3 Final Technical Audit** are unavailable:
- Exact schemas/enums for the **14 correlation rules**, **10 contradiction categories**, and **17 competing hypothesis templates** could not be verified and were **not** invented.
- Parser-specific event structures (`mmssms.db`, Contacts Provider, Chrome `History`, `NotificationHistory`, `UsageStats`, `batterystats.bin`) and boot-session BFU/AFU classification rules remain unimplemented/deferred.
- Identifier compatibility with any unavailable prior WP3 specification cannot be verified.

---

## 11. Test Coverage and Actual Results

Executed command inside `.venv` (`Python 3.10.10`, `pytest 9.2.0`):

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

- **Result:** `48 passed` (`0` failed, `0` skipped — `1` bootstrap test + `47` WP4.1 contract tests across `test_enums.py`, `test_identifiers.py`, `test_timestamps.py`, `test_models_and_safety.py`).
- Coverage verifies: exact enum values and rejection; context-independent Decimal canonicalization, module+qualname Enum identity, `-0.0` normalization, representation-preserving datetime IDs, domain/type separation, and concatenation safety; `interpret_timestamp` runtime type validation, `TimestampRecord` direct semantic validation, `NULL` vs `ZeroTimestampPolicy`, `SubMicrosecondPolicy` rounding ties and truncation toward zero, negative/boundary/overflow timestamps, and timezone vs clock-correction separation; `ClockAnchor` CRIT-04 rules, CRIT-05 provenance propagation, CRIT-06 defaults, generator materialization on `AuditManifest` and `ForensicFinding`, container/dataclass immutability guards, deterministic JSON serialization, and absence of prohibited forensic fields.

---

## 12. Deferred Decisions for Later Work Packages

| Work Package | Deferred Item | Reason |
| :--- | :--- | :--- |
| WP4.2 | SHA-256 file acquisition, working-copy handling, SQLite dual-view & WAL/SHM inspection | Out of WP4.1 contract scope; requires CRIT-01 implementation |
| WP4.3 | Artefact-specific event schemas & parsers (`mmssms.db`, Call Log, Chrome, Notifications, UsageStats, BatteryStats) | WP2 validation schema details unavailable |
| WP4.4 | Clock-jump correction engine, offset/uncertainty envelopes, timezone vs clock separation pipeline | Out of WP4.1 scope; contracts only in WP4.1 |
| WP4.5 | Timeline construction, boot-session/BFU/AFU segmentation | Missing WP2/WP3 BFU/AFU rules |
| WP4.6–WP4.8 | 14 correlation rules, 10 contradiction categories, 17 hypothesis templates, event graph, JSON Schema export | Original WP3 v1.0.0 specification unavailable |
