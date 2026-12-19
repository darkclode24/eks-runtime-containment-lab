"""Out-of-cluster non-VPC AWS Lambda IAM revoker for the EKS Runtime Containment Lab.

Writes one fixed-name inline Deny policy conditioned on
aws:PrincipalTag/kubernetes-pod-uid strictly on lab-victim-* roles.
Uses lazy boto3 import so local unit tests run with standard library only.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import json
import os
import re
import time
from typing import Any
from urllib.parse import unquote

INLINE_POLICY_NAME = "lab-runtime-pod-uid-deny"
IAM_INLINE_POLICY_MAX_CHARS = 10240
CONDITION_KEY = "aws:PrincipalTag/kubernetes-pod-uid"

INCIDENT_ID_RE = re.compile(r"^inc-[0-9a-f]{12}$")
VICTIM_ROLE_NAME_RE = re.compile(r"^lab-victim-[A-Za-z0-9_.-]+$")
VICTIM_ROLE_ARN_RE = re.compile(
    r"^arn:aws:iam::\d{12}:role/(lab-victim-[A-Za-z0-9_.-]+)$"
)


@dataclass
class RevokerState:
    """In-memory sliding-window state for rate-limiting revocations."""

    timestamps: list[float] = field(default_factory=list)

    def prune(self, now_epoch: float, window_seconds: float = 60.0) -> None:
        cutoff = now_epoch - window_seconds
        self.timestamps = [ts for ts in self.timestamps if ts >= cutoff]


_DEFAULT_STATE = RevokerState()


def _default_iam_client() -> Any:
    import boto3

    return boto3.client("iam")


def _response(status_code: int, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status_code,
        "body": json.dumps(payload, sort_keys=True),
    }


def _is_no_such_entity(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        err = response.get("Error")
        if isinstance(err, dict) and err.get("Code") == "NoSuchEntity":
            return True
    return "NoSuchEntity" in type(exc).__name__


def _resolve_victim_role_name(event: dict[str, Any]) -> tuple[str | None, str | None]:
    raw_name = event.get("role_name")
    raw_arn = event.get("role_arn")

    resolved_from_name: str | None = None
    resolved_from_arn: str | None = None

    if raw_name is not None and str(raw_name).strip():
        name = str(raw_name).strip()
        if not VICTIM_ROLE_NAME_RE.match(name):
            return None, f"Role name {name!r} is outside allowed lab-victim-* scope."
        resolved_from_name = name

    if raw_arn is not None and str(raw_arn).strip():
        arn = str(raw_arn).strip()
        match = VICTIM_ROLE_ARN_RE.match(arn)
        if not match:
            return None, f"Role ARN {arn!r} is outside allowed lab-victim-* scope."
        resolved_from_arn = match.group(1)

    if resolved_from_name and resolved_from_arn and resolved_from_name != resolved_from_arn:
        return None, "role_name and role_arn do not refer to the same role."

    resolved = resolved_from_name or resolved_from_arn
    if not resolved:
        return None, "role_name or role_arn is required."
    return resolved, None


def _statement_sid(incident_id: str) -> str:
    return f"DenyPodInc{incident_id[4:]}"


def _read_existing_policy(iam_client: Any, role_name: str) -> tuple[list[str], str | None, bool]:
    try:
        resp = iam_client.get_role_policy(RoleName=role_name, PolicyName=INLINE_POLICY_NAME)
    except Exception as exc:  # noqa: BLE001
        if _is_no_such_entity(exc):
            return [], None, False
        raise

    raw_doc = resp.get("PolicyDocument")
    if isinstance(raw_doc, str):
        doc = json.loads(unquote(raw_doc))
    elif isinstance(raw_doc, dict):
        doc = raw_doc
    else:
        return [], None, True

    uids: set[str] = set()
    existing_sid: str | None = None
    for stmt in doc.get("Statement", []):
        if not isinstance(stmt, dict):
            continue
        if existing_sid is None and isinstance(stmt.get("Sid"), str):
            existing_sid = stmt["Sid"]
        cond = stmt.get("Condition")
        if not isinstance(cond, dict):
            continue
        str_eq = cond.get("StringEquals")
        if not isinstance(str_eq, dict):
            continue
        val = str_eq.get(CONDITION_KEY)
        if isinstance(val, str) and val.strip():
            uids.add(val.strip())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    uids.add(item.strip())
    return sorted(uids), existing_sid, True


def _build_policy_json(denied_uids: Sequence[str], sid: str) -> tuple[dict[str, Any], str]:
    cleaned = sorted({u.strip() for u in denied_uids if isinstance(u, str) and u.strip()})
    if not cleaned:
        raise ValueError("denied_uids must contain at least one non-empty pod UID.")
    condition_value: str | list[str] = cleaned[0] if len(cleaned) == 1 else cleaned
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": sid,
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        CONDITION_KEY: condition_value,
                    }
                },
            }
        ],
    }
    serialized = json.dumps(policy_doc, sort_keys=True, separators=(",", ":"))
    return policy_doc, serialized


def _handle_cleanup(
    event: dict[str, Any],
    *,
    role_name: str,
    dry_run: bool,
    iam_client: Any,
) -> dict[str, Any]:
    existing_uids, existing_sid, exists = _read_existing_policy(iam_client, role_name)
    if not exists:
        return _response(
            200,
            {
                "status": "already_clean",
                "role_name": role_name,
                "inline_policy_name": INLINE_POLICY_NAME,
                "denied_uids": [],
                "dry_run": dry_run,
            },
        )

    if event.get("reset") is True:
        if not dry_run:
            iam_client.delete_role_policy(RoleName=role_name, PolicyName=INLINE_POLICY_NAME)
        return _response(
            200,
            {
                "status": "would_delete" if dry_run else "deleted",
                "role_name": role_name,
                "inline_policy_name": INLINE_POLICY_NAME,
                "removed_uids": existing_uids,
                "denied_uids": [],
                "dry_run": dry_run,
            },
        )

    target_uid = str(event.get("kubernetes_pod_uid") or "").strip()
    if not target_uid:
        return _response(
            400,
            {"error": "invalid_payload", "detail": "cleanup requires reset=true or kubernetes_pod_uid."},
        )

    remaining = [u for u in existing_uids if u != target_uid]
    if not remaining:
        if not dry_run:
            iam_client.delete_role_policy(RoleName=role_name, PolicyName=INLINE_POLICY_NAME)
        return _response(
            200,
            {
                "status": "would_delete" if dry_run else "deleted",
                "role_name": role_name,
                "inline_policy_name": INLINE_POLICY_NAME,
                "removed_uids": [target_uid] if target_uid in existing_uids else [],
                "denied_uids": [],
                "dry_run": dry_run,
            },
        )

    sid = existing_sid or "DenyCompromisedPodUids"
    policy_doc, serialized = _build_policy_json(remaining, sid)
    if len(serialized) > IAM_INLINE_POLICY_MAX_CHARS:
        return _response(
            429,
            {
                "error": "circuit_breaker_open",
                "reason": "policy_size_limit_exceeded",
                "policy_length": len(serialized),
                "max_chars": IAM_INLINE_POLICY_MAX_CHARS,
            },
        )

    if not dry_run:
        iam_client.put_role_policy(
            RoleName=role_name,
            PolicyName=INLINE_POLICY_NAME,
            PolicyDocument=serialized,
        )
    return _response(
        200,
        {
            "status": "would_update" if dry_run else "updated",
            "role_name": role_name,
            "inline_policy_name": INLINE_POLICY_NAME,
            "statement_sid": sid,
            "removed_uids": [target_uid] if target_uid in existing_uids else [],
            "denied_uids": remaining,
            "policy_length": len(serialized),
            "policy_document": policy_doc,
            "dry_run": dry_run,
        },
    )


def lambda_handler(
    event: dict[str, Any] | str,
    context: Any = None,
    *,
    iam_client: Any = None,
    state: RevokerState | None = None,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    """Handle IAM pod-UID revocation and cleanup requests for lab-victim-* roles."""
    del context  # Unused in stateless/test invocations.
    if isinstance(event, str):
        try:
            event = json.loads(event)
        except ValueError as exc:
            return _response(400, {"error": "invalid_json", "detail": str(exc)})

    if not isinstance(event, dict):
        return _response(400, {"error": "invalid_payload", "detail": "JSON object required."})

    env_dry_run = os.environ.get("DRY_RUN", "false").strip().lower() == "true"
    dry_run = bool(event.get("dry_run", False)) or env_dry_run
    max_per_min = int(os.environ.get("MAX_REVOCATIONS_PER_MINUTE", "5"))
    max_denied_uids = int(os.environ.get("MAX_DENIED_UIDS", "20"))
    now = float(now_epoch) if now_epoch is not None else time.time()

    role_name, role_err = _resolve_victim_role_name(event)
    if role_err is not None or role_name is None:
        return _response(403, {"error": "forbidden_role_scope", "detail": role_err})

    client = iam_client if iam_client is not None else _default_iam_client()
    revoker_state = state if state is not None else _DEFAULT_STATE

    if event.get("action") == "cleanup":
        return _handle_cleanup(event, role_name=role_name, dry_run=dry_run, iam_client=client)

    incident_id = str(event.get("incident_id") or "").strip()
    pod_uid = str(event.get("kubernetes_pod_uid") or "").strip()
    policy_name = str(event.get("policy_name") or "").strip()

    if not INCIDENT_ID_RE.match(incident_id):
        return _response(
            400,
            {"error": "invalid_payload", "detail": "incident_id must match inc-<12hex>."},
        )
    if not pod_uid:
        return _response(
            400,
            {"error": "invalid_payload", "detail": "kubernetes_pod_uid is required."},
        )
    if not policy_name:
        return _response(
            400,
            {"error": "invalid_payload", "detail": "policy_name is required."},
        )

    existing_uids, existing_sid, _ = _read_existing_policy(client, role_name)
    if pod_uid in existing_uids:
        sid = existing_sid or _statement_sid(incident_id)
        policy_doc, serialized = _build_policy_json(existing_uids, sid)
        return _response(
            200,
            {
                "status": "already_denied",
                "incident_id": incident_id,
                "role_name": role_name,
                "inline_policy_name": INLINE_POLICY_NAME,
                "statement_sid": sid,
                "denied_uids": existing_uids,
                "policy_length": len(serialized),
                "policy_document": policy_doc,
                "dry_run": dry_run,
            },
        )

    revoker_state.prune(now)
    if len(revoker_state.timestamps) >= max_per_min:
        return _response(
            429,
            {
                "error": "circuit_breaker_open",
                "reason": "rate_limit_exceeded",
                "incident_id": incident_id,
                "role_name": role_name,
                "max_revocations_per_minute": max_per_min,
            },
        )

    updated_uids = sorted({*existing_uids, pod_uid})
    if len(updated_uids) > max_denied_uids:
        return _response(
            429,
            {
                "error": "circuit_breaker_open",
                "reason": "max_denied_uids_exceeded",
                "incident_id": incident_id,
                "role_name": role_name,
                "max_denied_uids": max_denied_uids,
            },
        )

    sid = _statement_sid(incident_id)
    policy_doc, serialized = _build_policy_json(updated_uids, sid)
    if len(serialized) > IAM_INLINE_POLICY_MAX_CHARS:
        return _response(
            429,
            {
                "error": "circuit_breaker_open",
                "reason": "policy_size_limit_exceeded",
                "incident_id": incident_id,
                "role_name": role_name,
                "policy_length": len(serialized),
                "max_chars": IAM_INLINE_POLICY_MAX_CHARS,
            },
        )

    if dry_run:
        return _response(
            200,
            {
                "status": "dry_run",
                "incident_id": incident_id,
                "role_name": role_name,
                "inline_policy_name": INLINE_POLICY_NAME,
                "statement_sid": sid,
                "denied_uids": updated_uids,
                "policy_length": len(serialized),
                "policy_document": policy_doc,
                "dry_run": True,
                "would_put_policy": True,
            },
        )

    client.put_role_policy(
        RoleName=role_name,
        PolicyName=INLINE_POLICY_NAME,
        PolicyDocument=serialized,
    )
    revoker_state.timestamps.append(now)

    return _response(
        200,
        {
            "status": "revoked",
            "incident_id": incident_id,
            "role_name": role_name,
            "inline_policy_name": INLINE_POLICY_NAME,
            "statement_sid": sid,
            "denied_uids": updated_uids,
            "policy_length": len(serialized),
            "policy_document": policy_doc,
            "dry_run": False,
        },
    )
