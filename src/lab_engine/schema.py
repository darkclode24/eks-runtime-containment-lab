"""Canonical minimal OCSF-aligned JSONL schema and I/O helpers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from .incident import validate_incident_id

SCHEMA_VERSION = "1.0.0"

VALID_DATA_ORIGINS = frozenset({"live_aws", "synthetic"})
VALID_SOURCES = frozenset(
    {
        "tetragon",
        "k8s_event",
        "cloudtrail_mgmt",
        "cloudtrail_s3_data",
        "containment",
    }
)
VALID_STATUSES = frozenset(
    {
        "Success",
        "Failure",
        "Denied",
        "Blocked",
        "Allowed",
        "Alert",
        "Observed",
    }
)
VALID_OCSF_CLASS_UIDS = frozenset({1007, 2001, 2004, 3002, 4001, 6003})

REQUIRED_TOP_LEVEL_FIELDS = (
    "event_id",
    "time",
    "class_uid",
    "class_name",
    "severity_id",
    "activity_name",
    "source",
    "incident_id",
    "kubernetes_pod_uid",
    "status",
    "metadata",
    "actor",
    "resource",
    "details",
)


class SchemaValidationError(ValueError):
    """Raised when a record violates the canonical event schema."""


def parse_iso_utc(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError("Timestamp must be a non-empty string.")
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise SchemaValidationError(f"Invalid ISO-8601 timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_iso_utc(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with millisecond precision and Z suffix."""
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    millis = utc_dt.microsecond // 1000
    return f"{utc_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{millis:03d}Z"


def stable_json_dumps(value: Any) -> str:
    """Serialize a Python object deterministically as compact ASCII JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_event_id(
    *,
    source: str,
    time_iso: str,
    kubernetes_pod_uid: str,
    activity_name: str,
    actor: Mapping[str, Any],
    resource: Mapping[str, Any],
    details: Mapping[str, Any],
) -> str:
    """Compute a deterministic event identifier from canonical fields."""
    payload = stable_json_dumps(
        {
            "source": source,
            "time": time_iso,
            "kubernetes_pod_uid": kubernetes_pod_uid,
            "activity_name": activity_name,
            "actor": dict(actor),
            "resource": dict(resource),
            "details": dict(details),
        }
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"evt-{digest}"


def _require_non_empty_str(record: Mapping[str, Any], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"Field '{field}' must be a non-empty string.")
    return value.strip()


def _require_mapping(record: Mapping[str, Any], field: str) -> dict[str, Any]:
    value = record.get(field)
    if not isinstance(value, Mapping):
        raise SchemaValidationError(f"Field '{field}' must be a JSON object.")
    return dict(value)


def validate_event(record: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a canonical OCSF-aligned event record."""
    if not isinstance(record, Mapping):
        raise SchemaValidationError("Event record must be a JSON object.")

    missing = [field for field in REQUIRED_TOP_LEVEL_FIELDS if field not in record]
    if missing:
        raise SchemaValidationError(f"Missing required schema fields: {', '.join(missing)}.")

    event_id = _require_non_empty_str(record, "event_id")
    time_norm = format_iso_utc(parse_iso_utc(_require_non_empty_str(record, "time")))

    class_uid = record["class_uid"]
    if isinstance(class_uid, bool) or not isinstance(class_uid, int) or class_uid not in VALID_OCSF_CLASS_UIDS:
        raise SchemaValidationError(
            f"Field 'class_uid' must be one of {sorted(VALID_OCSF_CLASS_UIDS)}, got {class_uid!r}."
        )

    class_name = _require_non_empty_str(record, "class_name")

    severity_id = record["severity_id"]
    if isinstance(severity_id, bool) or not isinstance(severity_id, int) or not (0 <= severity_id <= 6):
        raise SchemaValidationError(
            f"Field 'severity_id' must be an integer between 0 and 6, got {severity_id!r}."
        )

    activity_name = _require_non_empty_str(record, "activity_name")
    source = _require_non_empty_str(record, "source")
    if source not in VALID_SOURCES:
        raise SchemaValidationError(f"Field 'source' must be one of {sorted(VALID_SOURCES)}, got {source!r}.")

    try:
        incident_id = validate_incident_id(_require_non_empty_str(record, "incident_id"))
    except ValueError as exc:
        raise SchemaValidationError(str(exc)) from exc

    pod_uid = _require_non_empty_str(record, "kubernetes_pod_uid")

    status = _require_non_empty_str(record, "status")
    if status not in VALID_STATUSES:
        raise SchemaValidationError(f"Field 'status' must be one of {sorted(VALID_STATUSES)}, got {status!r}.")

    metadata = _require_mapping(record, "metadata")
    meta_version = metadata.get("version")
    if not isinstance(meta_version, str) or not meta_version.strip():
        raise SchemaValidationError("Field 'metadata.version' must be a non-empty string.")
    data_origin = metadata.get("data_origin")
    if not isinstance(data_origin, str) or data_origin not in VALID_DATA_ORIGINS:
        raise SchemaValidationError(
            f"Field 'metadata.data_origin' must be one of {sorted(VALID_DATA_ORIGINS)}, got {data_origin!r}."
        )
    product = metadata.get("product")
    if not isinstance(product, str) or not product.strip():
        raise SchemaValidationError("Field 'metadata.product' must be a non-empty string.")

    actor = _require_mapping(record, "actor")
    resource = _require_mapping(record, "resource")
    details = _require_mapping(record, "details")

    normalized: dict[str, Any] = {
        "event_id": event_id,
        "time": time_norm,
        "class_uid": class_uid,
        "class_name": class_name,
        "severity_id": severity_id,
        "activity_name": activity_name,
        "source": source,
        "incident_id": incident_id,
        "kubernetes_pod_uid": pod_uid,
        "status": status,
        "metadata": {
            "version": meta_version.strip(),
            "product": product.strip(),
            "data_origin": data_origin,
            **{k: v for k, v in metadata.items() if k not in {"version", "product", "data_origin"}},
        },
        "actor": actor,
        "resource": resource,
        "details": details,
    }
    return normalized


def make_canonical_event(
    *,
    time: str,
    class_uid: int,
    class_name: str,
    severity_id: int,
    activity_name: str,
    source: str,
    incident_id: str,
    kubernetes_pod_uid: str,
    status: str,
    data_origin: str,
    product: str = "eks-runtime-containment-lab",
    actor: Mapping[str, Any] | None = None,
    resource: Mapping[str, Any] | None = None,
    details: Mapping[str, Any] | None = None,
    event_id: str | None = None,
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct and strictly validate a canonical event dict."""
    time_norm = format_iso_utc(parse_iso_utc(time))
    actor_dict = dict(actor) if actor is not None else {}
    resource_dict = dict(resource) if resource is not None else {}
    details_dict = dict(details) if details is not None else {}
    metadata_dict: dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "product": product,
        "data_origin": data_origin,
    }
    if extra_metadata:
        for key, value in extra_metadata.items():
            if key not in {"version", "product", "data_origin"}:
                metadata_dict[key] = value

    resolved_event_id = event_id or compute_event_id(
        source=source,
        time_iso=time_norm,
        kubernetes_pod_uid=kubernetes_pod_uid,
        activity_name=activity_name,
        actor=actor_dict,
        resource=resource_dict,
        details=details_dict,
    )
    return validate_event(
        {
            "event_id": resolved_event_id,
            "time": time_norm,
            "class_uid": class_uid,
            "class_name": class_name,
            "severity_id": severity_id,
            "activity_name": activity_name,
            "source": source,
            "incident_id": incident_id,
            "kubernetes_pod_uid": kubernetes_pod_uid,
            "status": status,
            "metadata": metadata_dict,
            "actor": actor_dict,
            "resource": resource_dict,
            "details": details_dict,
        }
    )


def read_jsonl(path: Path | str, *, validate: bool = False) -> list[dict[str, Any]]:
    """Read UTF-8 JSONL records from disk, optionally enforcing canonical validation."""
    target = Path(path)
    records: list[dict[str, Any]] = []
    with target.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise SchemaValidationError(f"Invalid JSON at {target}:{line_no}: {exc.msg}") from exc
            if not isinstance(parsed, dict):
                raise SchemaValidationError(f"Expected JSON object at {target}:{line_no}.")
            if validate:
                parsed = validate_event(parsed)
            records.append(parsed)
    return records


def write_jsonl(
    path: Path | str,
    records: Iterable[Mapping[str, Any]],
    *,
    validate: bool = False,
    sort_keys: bool = True,
) -> int:
    """Write records deterministically as UTF-8 JSONL with LF line endings."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with target.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            item = validate_event(record) if validate else dict(record)
            handle.write(
                json.dumps(item, sort_keys=sort_keys, separators=(",", ":"), ensure_ascii=True) + "\n"
            )
            count += 1
    return count
