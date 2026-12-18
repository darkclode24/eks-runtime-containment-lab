"""Pure-Python offline engine for the EKS Runtime Containment Lab."""

from __future__ import annotations

from .benchmark import (
    REAL_VS_MOCKED_CONTRACT,
    BenchmarkMismatchError,
    compute_bundle_benchmarks,
    compute_incident_metrics,
    render_real_vs_mocked_table,
    verify_benchmark_metrics,
)
from .containment import (
    DEFAULT_INLINE_POLICY_NAME,
    IAM_INLINE_POLICY_MAX_CHARS,
    CircuitBreaker,
    ContainmentDecision,
    ContainmentEngine,
    PolicyLimitError,
    build_inline_deny_policy,
)
from .correlator import (
    build_incident_timelines,
    correlate_directory,
    correlate_events,
    load_layer_records,
    write_correlated_jsonl,
)
from .incident import generate_incident_id, iam_statement_sid, validate_incident_id
from .schema import (
    SCHEMA_VERSION,
    SchemaValidationError,
    format_iso_utc,
    make_canonical_event,
    parse_iso_utc,
    read_jsonl,
    validate_event,
    write_jsonl,
)
from .scrubber import (
    CustodyVerificationError,
    SecretLeakError,
    assert_no_secrets,
    pseudonymize_value,
    scrub_directory,
    scrub_payload,
    sha256_file,
    verify_cloudtrail_validation_receipt,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "SCHEMA_VERSION",
    "DEFAULT_INLINE_POLICY_NAME",
    "IAM_INLINE_POLICY_MAX_CHARS",
    "REAL_VS_MOCKED_CONTRACT",
    "BenchmarkMismatchError",
    "CircuitBreaker",
    "ContainmentDecision",
    "ContainmentEngine",
    "CustodyVerificationError",
    "PolicyLimitError",
    "SchemaValidationError",
    "SecretLeakError",
    "assert_no_secrets",
    "build_incident_timelines",
    "build_inline_deny_policy",
    "compute_bundle_benchmarks",
    "compute_incident_metrics",
    "correlate_directory",
    "correlate_events",
    "format_iso_utc",
    "generate_incident_id",
    "iam_statement_sid",
    "load_layer_records",
    "make_canonical_event",
    "parse_iso_utc",
    "pseudonymize_value",
    "read_jsonl",
    "render_real_vs_mocked_table",
    "scrub_directory",
    "scrub_payload",
    "sha256_file",
    "validate_event",
    "validate_incident_id",
    "verify_benchmark_metrics",
    "verify_cloudtrail_validation_receipt",
    "write_correlated_jsonl",
    "write_jsonl",
]
