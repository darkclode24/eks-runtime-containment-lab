"""Deterministic incident identifiers and IAM-safe Statement Sids."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re

INCIDENT_ID_RE = re.compile(r"^inc-[0-9a-f]{12}$")
IAM_SID_RE = re.compile(r"^[A-Za-z0-9]+$")


def _normalize_iso_for_id(detection_time_iso: str) -> str:
    if not isinstance(detection_time_iso, str) or not detection_time_iso.strip():
        raise ValueError("detection_time_iso must be a non-empty ISO-8601 string.")
    cleaned = detection_time_iso.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    utc_dt = dt.astimezone(timezone.utc)
    millis = utc_dt.microsecond // 1000
    return f"{utc_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{millis:03d}Z"


def generate_incident_id(
    pod_uid: str,
    policy_name: str,
    detection_time_iso: str,
    namespace: str = "victim-app",
) -> str:
    """Generate a deterministic `inc-<12hex>` identifier shared across layers."""
    if not isinstance(pod_uid, str) or not pod_uid.strip():
        raise ValueError("pod_uid must be a non-empty string.")
    if not isinstance(policy_name, str) or not policy_name.strip():
        raise ValueError("policy_name must be a non-empty string.")
    if not isinstance(namespace, str) or not namespace.strip():
        raise ValueError("namespace must be a non-empty string.")

    normalized_time = _normalize_iso_for_id(detection_time_iso)
    canonical = "|".join(
        [
            namespace.strip(),
            pod_uid.strip(),
            policy_name.strip(),
            normalized_time,
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"inc-{digest}"


def validate_incident_id(incident_id: str) -> str:
    """Validate that an incident ID matches `inc-<12hex>`."""
    if not isinstance(incident_id, str) or not INCIDENT_ID_RE.match(incident_id.strip()):
        raise ValueError(f"Invalid incident_id {incident_id!r}; expected format 'inc-<12hex>'.")
    return incident_id.strip()


def iam_statement_sid(incident_id: str, prefix: str = "DenyPod") -> str:
    """Return an alphanumeric IAM Statement Sid with no dashes or invalid chars."""
    valid_id = validate_incident_id(incident_id)
    clean_prefix = re.sub(r"[^A-Za-z0-9]", "", prefix)
    if not clean_prefix:
        raise ValueError("IAM Sid prefix must contain at least one alphanumeric character.")
    hex_suffix = valid_id[4:]
    sid = f"{clean_prefix}Inc{hex_suffix}"
    if len(sid) > 128 or not IAM_SID_RE.match(sid):
        raise ValueError(f"Generated IAM Sid is invalid: {sid!r}")
    return sid
