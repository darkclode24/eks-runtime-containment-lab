"""Cross-layer correlator joining Tetragon, Kubernetes, and CloudTrail telemetry."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
import json
from pathlib import Path
import re
from typing import Any

from .incident import generate_incident_id, validate_incident_id
from .schema import (
    VALID_DATA_ORIGINS,
    SchemaValidationError,
    format_iso_utc,
    make_canonical_event,
    parse_iso_utc,
    read_jsonl,
    stable_json_dumps,
    write_jsonl,
)

INCIDENT_IN_TEXT_RE = re.compile(r"\b(inc-[0-9a-f]{12})\b")
SID_INCIDENT_RE = re.compile(r"Inc([0-9a-f]{12})$")
DEFAULT_BENCHMARK_EPOCH = "2026-01-01T00:00:00.000Z"


def _normalize_origin(value: Any, fallback: str | None) -> str:
    if isinstance(value, str) and value in VALID_DATA_ORIGINS:
        return value
    if fallback is not None:
        if fallback not in VALID_DATA_ORIGINS:
            raise SchemaValidationError(f"Unsupported data_origin: {fallback!r}")
        return fallback
    raise SchemaValidationError(
        "Missing metadata/data_origin ('live_aws' or 'synthetic'); pass data_origin explicitly."
    )


def _extract_time(raw: Mapping[str, Any], candidates: Sequence[str]) -> str:
    for key in candidates:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return format_iso_utc(parse_iso_utc(value))
    metadata = raw.get("metadata")
    if isinstance(metadata, Mapping):
        for key in ("creationTimestamp", "timestamp"):
            value = metadata.get(key)
            if isinstance(value, str) and value.strip():
                return format_iso_utc(parse_iso_utc(value))
    return DEFAULT_BENCHMARK_EPOCH


def _extract_incident_id_hint(raw: Mapping[str, Any]) -> str | None:
    direct = raw.get("incident_id")
    if isinstance(direct, str):
        try:
            return validate_incident_id(direct)
        except ValueError:
            pass
    metadata = raw.get("metadata")
    if isinstance(metadata, Mapping):
        annotations = metadata.get("annotations")
        if isinstance(annotations, Mapping):
            ann = annotations.get("lab.eks/incident-id") or annotations.get("incident_id")
            if isinstance(ann, str):
                try:
                    return validate_incident_id(ann)
                except ValueError:
                    pass
    for field in ("message", "note", "reason"):
        value = raw.get(field)
        if isinstance(value, str):
            match = INCIDENT_IN_TEXT_RE.search(value)
            if match:
                return match.group(1)
    return None


def _parse_policy_document(raw_doc: Any) -> dict[str, Any] | None:
    if isinstance(raw_doc, Mapping):
        return dict(raw_doc)
    if isinstance(raw_doc, str) and raw_doc.strip():
        try:
            parsed = json.loads(raw_doc)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, Mapping):
            return dict(parsed)
    return None


def _extract_from_iam_policy(raw: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
    """Return (target_pod_uid, incident_id_hint, statement_sid) from iam:PutRolePolicy."""
    req = raw.get("requestParameters")
    if not isinstance(req, Mapping):
        return None, None, None
    doc = _parse_policy_document(req.get("policyDocument"))
    if doc is None:
        return None, None, None
    statements = doc.get("Statement")
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        return None, None, None

    target_uid: str | None = None
    inc_hint: str | None = None
    sid_out: str | None = None
    for stmt in statements:
        if not isinstance(stmt, Mapping):
            continue
        sid = stmt.get("Sid")
        if isinstance(sid, str) and sid:
            sid_out = sid
            match = SID_INCIDENT_RE.search(sid)
            if match and inc_hint is None:
                inc_hint = f"inc-{match.group(1)}"
        condition = stmt.get("Condition")
        if isinstance(condition, Mapping):
            for op in ("StringEquals", "StringEqualsIfExists"):
                block = condition.get(op)
                if not isinstance(block, Mapping):
                    continue
                val = block.get("aws:PrincipalTag/kubernetes-pod-uid")
                if isinstance(val, str) and val.strip():
                    target_uid = val.strip()
                    break
                if isinstance(val, list) and val:
                    # Prefer the last UID added if list is ordered.
                    candidate = val[-1]
                    if isinstance(candidate, str) and candidate.strip():
                        target_uid = candidate.strip()
                        break
        if target_uid:
            break
    return target_uid, inc_hint, sid_out


def _extract_cloudtrail_pod_uid(raw: Mapping[str, Any]) -> str | None:
    for key in ("kubernetes_pod_uid", "kubernetes-pod-uid"):
        val = raw.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    user_identity = raw.get("userIdentity")
    if isinstance(user_identity, Mapping):
        for tag_container in (
            user_identity.get("principalTags"),
            user_identity.get("sessionContext", {}).get("principalTags")
            if isinstance(user_identity.get("sessionContext"), Mapping)
            else None,
            user_identity.get("sessionContext", {}).get("attributes")
            if isinstance(user_identity.get("sessionContext"), Mapping)
            else None,
            user_identity.get("sessionContext", {}).get("sessionIssuer")
            if isinstance(user_identity.get("sessionContext"), Mapping)
            else None,
        ):
            if isinstance(tag_container, Mapping):
                for tag_key in ("kubernetes-pod-uid", "kubernetes_pod_uid"):
                    val = tag_container.get(tag_key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
                nested = tag_container.get("principalTags")
                if isinstance(nested, Mapping):
                    for tag_key in ("kubernetes-pod-uid", "kubernetes_pod_uid"):
                        val = nested.get(tag_key)
                        if isinstance(val, str) and val.strip():
                            return val.strip()

    # Check requestParameters / tags fallback for sts:GetCallerIdentity or PutRolePolicy.
    if raw.get("eventName") == "PutRolePolicy":
        target_uid, _, _ = _extract_from_iam_policy(raw)
        if target_uid:
            return target_uid

    tags = raw.get("tags")
    if isinstance(tags, Mapping):
        for tag_key in ("kubernetes-pod-uid", "kubernetes_pod_uid"):
            val = tags.get(tag_key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def _extract_tetragon_fields(raw: Mapping[str, Any]) -> dict[str, Any]:
    event_body: Mapping[str, Any] = raw
    event_type = "process_exec"
    for candidate in ("process_lsm", "process_kprobe", "process_exec"):
        nested = raw.get(candidate)
        if isinstance(nested, Mapping):
            event_body = nested
            event_type = candidate
            break
    if isinstance(raw.get("event_type"), str):
        event_type = str(raw["event_type"])

    process = event_body.get("process")
    process_map = process if isinstance(process, Mapping) else {}
    parent = event_body.get("parent")
    parent_map = parent if isinstance(parent, Mapping) else {}
    pod = process_map.get("pod")
    if not isinstance(pod, Mapping):
        pod = raw.get("pod") if isinstance(raw.get("pod"), Mapping) else {}

    pod_uid = str(
        raw.get("kubernetes_pod_uid")
        or raw.get("kubernetes-pod-uid")
        or pod.get("uid")
        or "unknown-pod-uid"
    ).strip()
    namespace = str(raw.get("namespace") or pod.get("namespace") or "victim-app").strip()
    pod_name = str(raw.get("pod_name") or pod.get("name") or "unknown-pod").strip()
    binary = str(raw.get("binary") or process_map.get("binary") or "").strip()
    arguments = str(raw.get("arguments") or process_map.get("arguments") or "").strip()
    parent_binary = str(raw.get("parent_binary") or parent_map.get("binary") or "").strip()
    policy_name = str(
        raw.get("policy_name")
        or event_body.get("policy_name")
        or (raw.get("policy") or {}).get("name", "")
        if isinstance(raw.get("policy"), Mapping)
        else raw.get("policy_name") or event_body.get("policy_name") or "tetragon-observed"
    ).strip()
    action = str(raw.get("action") or event_body.get("action") or "Post").strip()
    hook = str(
        raw.get("function_name")
        or event_body.get("function_name")
        or event_body.get("hook")
        or ""
    ).strip()

    args_list = event_body.get("args")
    file_path = ""
    if isinstance(raw.get("file_path"), str):
        file_path = raw["file_path"]
    elif isinstance(args_list, list):
        for item in args_list:
            if isinstance(item, Mapping):
                file_arg = item.get("file_arg")
                if isinstance(file_arg, Mapping) and isinstance(file_arg.get("path"), str):
                    file_path = file_arg["path"]
                    break
                string_arg = item.get("string_arg")
                if isinstance(string_arg, str) and "eks-pod-identity-token" in string_arg:
                    file_path = string_arg
                    break
    if not file_path and "eks-pod-identity-token" in arguments:
        file_path = "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"

    return {
        "time": _extract_time(raw, ("time", "timestamp")),
        "event_type": event_type,
        "pod_uid": pod_uid,
        "namespace": namespace,
        "pod_name": pod_name,
        "binary": binary,
        "arguments": arguments,
        "parent_binary": parent_binary,
        "policy_name": policy_name,
        "action": action,
        "hook": hook,
        "file_path": file_path,
        "return_value": raw.get("return_value", event_body.get("return_value")),
        "scenario": raw.get("scenario"),
        "evasion_mode": raw.get("evasion_mode"),
        "incident_id_hint": _extract_incident_id_hint(raw),
        "data_origin": raw.get("data_origin")
        or (raw.get("metadata", {}).get("data_origin") if isinstance(raw.get("metadata"), Mapping) else None),
    }


def _extract_k8s_fields(raw: Mapping[str, Any]) -> dict[str, Any]:
    involved = raw.get("involvedObject")
    involved_map = involved if isinstance(involved, Mapping) else {}
    metadata = raw.get("metadata")
    metadata_map = metadata if isinstance(metadata, Mapping) else {}
    annotations = metadata_map.get("annotations")
    annotations_map = annotations if isinstance(annotations, Mapping) else {}

    pod_uid = str(
        raw.get("kubernetes_pod_uid")
        or raw.get("kubernetes-pod-uid")
        or involved_map.get("uid")
        or "unknown-pod-uid"
    ).strip()
    namespace = str(
        raw.get("namespace") or involved_map.get("namespace") or metadata_map.get("namespace") or "victim-app"
    ).strip()
    pod_name = str(raw.get("pod_name") or involved_map.get("name") or "unknown-pod").strip()
    reason = str(raw.get("reason") or "RuntimeWarning").strip()
    message = str(raw.get("message") or "").strip()
    event_type = str(raw.get("type") or "Warning").strip()
    policy_name = str(
        raw.get("policy_name")
        or annotations_map.get("lab.eks/policy-name")
        or ""
    ).strip()
    exit_code = raw.get("exit_code")
    if exit_code is None and "137" in message:
        exit_code = 137

    return {
        "time": _extract_time(raw, ("eventTime", "lastTimestamp", "firstTimestamp", "time", "timestamp")),
        "pod_uid": pod_uid,
        "namespace": namespace,
        "pod_name": pod_name,
        "reason": reason,
        "message": message,
        "event_type": event_type,
        "policy_name": policy_name,
        "exit_code": exit_code,
        "scenario": raw.get("scenario"),
        "incident_id_hint": _extract_incident_id_hint(raw),
        "data_origin": raw.get("data_origin") or metadata_map.get("data_origin"),
    }


def _extract_cloudtrail_pod_name(raw: Mapping[str, Any]) -> str:
    direct = raw.get("pod_name")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    req = raw.get("requestParameters")
    if isinstance(req, Mapping):
        req_tags = req.get("tags")
        if isinstance(req_tags, list):
            for entry in req_tags:
                if not isinstance(entry, Mapping):
                    continue
                if entry.get("key") in ("kubernetes-pod-name", "kubernetes_pod_name"):
                    val = entry.get("value")
                    if isinstance(val, str) and val.strip():
                        return val.strip()
        elif isinstance(req_tags, Mapping):
            for tag_key in ("kubernetes-pod-name", "kubernetes_pod_name"):
                val = req_tags.get(tag_key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    tags = raw.get("tags")
    if isinstance(tags, Mapping):
        for tag_key in ("kubernetes-pod-name", "kubernetes_pod_name"):
            val = tags.get(tag_key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _extract_cloudtrail_fields(raw: Mapping[str, Any], default_source: str | None = None) -> dict[str, Any]:
    event_source = str(raw.get("eventSource") or "").strip()
    event_name = str(raw.get("eventName") or "").strip()
    is_s3_data = (
        default_source == "cloudtrail_s3_data"
        or (event_source == "s3.amazonaws.com" and event_name in {"GetObject", "PutObject", "HeadObject", "ListObjectsV2"})
    )
    source = "cloudtrail_s3_data" if is_s3_data else "cloudtrail_mgmt"

    user_identity = raw.get("userIdentity")
    user_id_map = user_identity if isinstance(user_identity, Mapping) else {}
    session_ctx = user_id_map.get("sessionContext")
    session_ctx_map = session_ctx if isinstance(session_ctx, Mapping) else {}
    issuer = session_ctx_map.get("sessionIssuer")
    issuer_map = issuer if isinstance(issuer, Mapping) else {}

    req = raw.get("requestParameters")
    req_map = req if isinstance(req, Mapping) else {}
    error_code = raw.get("errorCode")
    error_message = raw.get("errorMessage")
    vpc_endpoint_id = raw.get("vpcEndpointId") or req_map.get("vpcEndpointId")
    additional = raw.get("additionalEventData")
    additional_map = additional if isinstance(additional, Mapping) else {}
    http_status = raw.get("http_status") or additional_map.get("httpStatusCode")
    if http_status is None:
        if error_code in {"AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation"}:
            http_status = 403
        elif not error_code:
            http_status = 200

    target_pod_uid: str | None = None
    policy_inc_hint: str | None = None
    iam_sid: str | None = None
    inline_policy_name: str | None = None
    if event_name == "PutRolePolicy":
        target_pod_uid, policy_inc_hint, iam_sid = _extract_from_iam_policy(raw)
        if isinstance(req_map.get("policyName"), str):
            inline_policy_name = req_map["policyName"]

    pod_uid = target_pod_uid or _extract_cloudtrail_pod_uid(raw) or "unknown-pod-uid"
    role_arn = str(
        issuer_map.get("arn")
        or user_id_map.get("arn")
        or req_map.get("roleName")
        or ""
    ).strip()

    cloudtrail_visible_time = raw.get("cloudtrail_visible_time") or raw.get("ingestionTime")
    if isinstance(cloudtrail_visible_time, str) and cloudtrail_visible_time.strip():
        cloudtrail_visible_time = format_iso_utc(parse_iso_utc(cloudtrail_visible_time))
    else:
        cloudtrail_visible_time = None

    return {
        "time": _extract_time(raw, ("eventTime", "time", "timestamp")),
        "source": source,
        "event_source": event_source,
        "event_name": event_name,
        "pod_uid": pod_uid,
        "pod_name": _extract_cloudtrail_pod_name(raw),
        "role_arn": role_arn,
        "source_ip": raw.get("sourceIPAddress"),
        "vpc_endpoint_id": vpc_endpoint_id,
        "bucket": req_map.get("bucketName"),
        "object_key": req_map.get("key"),
        "error_code": error_code,
        "error_message": error_message,
        "http_status": http_status,
        "cloudtrail_event_id": raw.get("eventID"),
        "cloudtrail_visible_time": cloudtrail_visible_time,
        "vpce_mismatch": bool(raw.get("vpce_mismatch") or (
            isinstance(error_message, str) and "aws:sourcevpce" in error_message.lower()
        )),
        "iam_statement_sid": iam_sid,
        "inline_policy_name": inline_policy_name,
        "scenario": raw.get("scenario"),
        "role_kind": raw.get("role_kind"),
        "incident_id_hint": _extract_incident_id_hint(raw) or policy_inc_hint,
        "data_origin": raw.get("data_origin")
        or (raw.get("metadata", {}).get("data_origin") if isinstance(raw.get("metadata"), Mapping) else None),
    }


def _dedupe_and_sort_records(items: Iterable[dict[str, Any]], key_fn: Any) -> list[dict[str, Any]]:
    return sorted(items, key=lambda item: (key_fn(item), stable_json_dumps(item)))


def correlate_events(
    *,
    tetragon_events: Sequence[Mapping[str, Any]] = (),
    k8s_events: Sequence[Mapping[str, Any]] = (),
    cloudtrail_mgmt_events: Sequence[Mapping[str, Any]] = (),
    cloudtrail_s3_events: Sequence[Mapping[str, Any]] = (),
    data_origin: str | None = None,
) -> list[dict[str, Any]]:
    """Normalize and correlate multi-layer telemetry into deterministic canonical events."""
    parsed_tet = _dedupe_and_sort_records(
        [_extract_tetragon_fields(r) for r in tetragon_events],
        lambda x: (x["time"], x["pod_uid"], x["policy_name"], x["binary"], x["event_type"]),
    )
    parsed_k8s = _dedupe_and_sort_records(
        [_extract_k8s_fields(r) for r in k8s_events],
        lambda x: (x["time"], x["pod_uid"], x["reason"], x["message"]),
    )
    parsed_ct = _dedupe_and_sort_records(
        [
            *[_extract_cloudtrail_fields(r, "cloudtrail_mgmt") for r in cloudtrail_mgmt_events],
            *[_extract_cloudtrail_fields(r, "cloudtrail_s3_data") for r in cloudtrail_s3_events],
        ],
        lambda x: (x["time"], x["source"], x["pod_uid"], x["event_name"], str(x["cloudtrail_event_id"] or "")),
    )

    # Check data origin consistency across all records.
    discovered_origins: set[str] = set()
    for group in (parsed_tet, parsed_k8s, parsed_ct):
        for item in group:
            origin = item.get("data_origin")
            if isinstance(origin, str) and origin in VALID_DATA_ORIGINS:
                discovered_origins.add(origin)

    if data_origin is not None:
        resolved_origin = _normalize_origin(data_origin, None)
    elif len(discovered_origins) == 1:
        resolved_origin = next(iter(discovered_origins))
    elif len(discovered_origins) > 1:
        raise SchemaValidationError(
            f"Mixed data_origin values detected ({sorted(discovered_origins)}); separate live_aws and synthetic bundles."
        )
    else:
        raise SchemaValidationError(
            "Unable to determine data_origin from input events; specify 'live_aws' or 'synthetic'."
        )

    # Build deterministic incident anchors from Tetragon events first.
    anchors_by_pod: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)
    incident_ids_seen: dict[str, str] = {}
    pod_namespace: dict[str, str] = {}
    pod_name_map: dict[str, str] = {}

    for item in parsed_tet:
        pod_uid = item["pod_uid"]
        namespace = item["namespace"]
        pod_namespace.setdefault(pod_uid, namespace)
        if item["pod_name"] != "unknown-pod":
            pod_name_map.setdefault(pod_uid, item["pod_name"])
        inc_id = item["incident_id_hint"] or generate_incident_id(
            pod_uid=pod_uid,
            policy_name=item["policy_name"],
            detection_time_iso=item["time"],
            namespace=namespace,
        )
        item["resolved_incident_id"] = inc_id
        anchors_by_pod[pod_uid].append((item["time"], inc_id, item["policy_name"], namespace))
        incident_ids_seen[inc_id] = pod_uid

    for item in parsed_k8s:
        pod_uid = item["pod_uid"]
        pod_namespace.setdefault(pod_uid, item["namespace"])
        if item["pod_name"] != "unknown-pod":
            pod_name_map.setdefault(pod_uid, item["pod_name"])

    for item in parsed_ct:
        pod_uid = item["pod_uid"]
        if item["pod_name"]:
            pod_name_map.setdefault(pod_uid, item["pod_name"])

    def resolve_incident_for_pod(
        *,
        pod_uid: str,
        event_time: str,
        hint: str | None,
        fallback_policy: str,
    ) -> str:
        if hint:
            return hint
        anchors = anchors_by_pod.get(pod_uid)
        if anchors:
            # Choose the latest anchor at or before event_time; otherwise the earliest anchor for that pod.
            event_dt = parse_iso_utc(event_time)
            prior = [a for a in anchors if parse_iso_utc(a[0]) <= event_dt]
            chosen = prior[-1] if prior else anchors[0]
            return chosen[1]
        namespace = pod_namespace.get(pod_uid, "victim-app")
        return generate_incident_id(
            pod_uid=pod_uid,
            policy_name=fallback_policy,
            detection_time_iso=event_time,
            namespace=namespace,
        )

    canonical: list[dict[str, Any]] = []

    for item in parsed_tet:
        action = item["action"]
        is_blocked = action in {"Override", "Sigkill", "SIGKILL", "Block"} or item["return_value"] == -1
        status = "Blocked" if is_blocked else ("Alert" if "tier2" in item["policy_name"].lower() else "Observed")
        severity_id = 5 if item["event_type"] == "process_lsm" or "tier1" in item["policy_name"].lower() else (
            4 if "tier2" in item["policy_name"].lower() else 1
        )
        details: dict[str, Any] = {
            "event_type": item["event_type"],
            "action": action,
            "hook": item["hook"],
            "arguments": item["arguments"],
            "file_path": item["file_path"],
            "return_value": item["return_value"],
        }
        if item["scenario"]:
            details["scenario"] = item["scenario"]
        if item["evasion_mode"]:
            details["evasion_mode"] = item["evasion_mode"]

        canonical.append(
            make_canonical_event(
                time=item["time"],
                class_uid=1007,
                class_name="Process Activity",
                severity_id=severity_id,
                activity_name=item["hook"] or item["event_type"],
                source="tetragon",
                incident_id=item["resolved_incident_id"],
                kubernetes_pod_uid=item["pod_uid"],
                status=status,
                data_origin=resolved_origin,
                actor={
                    "namespace": item["namespace"],
                    "pod_name": item["pod_name"],
                    "binary": item["binary"],
                    "parent_binary": item["parent_binary"],
                },
                resource={
                    "policy_name": item["policy_name"],
                    "file_path": item["file_path"],
                },
                details=details,
            )
        )

    for item in parsed_k8s:
        inc_id = resolve_incident_for_pod(
            pod_uid=item["pod_uid"],
            event_time=item["time"],
            hint=item["incident_id_hint"],
            fallback_policy=item["policy_name"] or item["reason"],
        )
        details = {
            "event_type": item["event_type"],
            "reason": item["reason"],
            "message": item["message"],
        }
        if item["exit_code"] is not None:
            details["exit_code"] = item["exit_code"]
        if item["scenario"]:
            details["scenario"] = item["scenario"]

        canonical.append(
            make_canonical_event(
                time=item["time"],
                class_uid=2004,
                class_name="Detection Finding",
                severity_id=4 if item["event_type"] == "Warning" else 1,
                activity_name=item["reason"],
                source="k8s_event",
                incident_id=inc_id,
                kubernetes_pod_uid=item["pod_uid"],
                status="Alert" if item["event_type"] == "Warning" else "Observed",
                data_origin=resolved_origin,
                actor={
                    "namespace": item["namespace"],
                    "pod_name": item["pod_name"],
                },
                resource={
                    "policy_name": item["policy_name"],
                },
                details=details,
            )
        )

    for item in parsed_ct:
        inc_id = resolve_incident_for_pod(
            pod_uid=item["pod_uid"],
            event_time=item["time"],
            hint=item["incident_id_hint"],
            fallback_policy=f"cloudtrail-{item['event_name'].lower() or 'api'}",
        )
        error_code = item["error_code"]
        http_status = item["http_status"]
        if error_code == "AccessDenied" or http_status == 403:
            status = "Denied"
            severity_id = 4
        elif error_code:
            status = "Failure"
            severity_id = 3
        else:
            status = "Success"
            severity_id = 2 if item["event_name"] == "PutRolePolicy" else 1

        api_service = item["event_source"].split(".")[0] if item["event_source"] else "aws"
        activity_name = f"{api_service}:{item['event_name']}" if item["event_name"] else api_service

        details = {
            "event_source": item["event_source"],
            "event_name": item["event_name"],
            "http_status": http_status,
            "error_code": error_code,
            "error_message": item["error_message"],
            "source_ip": item["source_ip"],
            "vpc_endpoint_id": item["vpc_endpoint_id"],
            "vpce_mismatch": item["vpce_mismatch"],
            "cloudtrail_event_id": item["cloudtrail_event_id"],
            "cloudtrail_visible_time": item["cloudtrail_visible_time"],
        }
        if item["iam_statement_sid"]:
            details["iam_statement_sid"] = item["iam_statement_sid"]
        if item["scenario"]:
            details["scenario"] = item["scenario"]
        if item["role_kind"]:
            details["role_kind"] = item["role_kind"]

        canonical.append(
            make_canonical_event(
                time=item["time"],
                class_uid=6003,
                class_name="API Activity",
                severity_id=severity_id,
                activity_name=activity_name,
                source=item["source"],
                incident_id=inc_id,
                kubernetes_pod_uid=item["pod_uid"],
                status=status,
                data_origin=resolved_origin,
                actor={
                    "namespace": pod_namespace.get(item["pod_uid"], "victim-app"),
                    "pod_name": pod_name_map.get(item["pod_uid"], ""),
                    "role_arn": item["role_arn"],
                    "principal_tag_pod_uid": item["pod_uid"],
                },
                resource={
                    "bucket": item["bucket"],
                    "object_key": item["object_key"],
                    "vpc_endpoint_id": item["vpc_endpoint_id"],
                    "policy_name": item["inline_policy_name"],
                },
                details=details,
            )
        )

    canonical.sort(key=lambda e: (e["time"], e["source"], e["incident_id"], e["event_id"]))
    return canonical


def _load_json_or_jsonl_records(path: Path) -> list[dict[str, Any]]:
    if path.suffix == ".jsonl":
        return read_jsonl(path, validate=False)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and isinstance(data.get("Records"), list):
        return [r for r in data["Records"] if isinstance(r, dict)]
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        return [data]
    return []


def load_layer_records(input_dir: Path | str) -> dict[str, list[dict[str, Any]]]:
    """Load Tetragon, K8s, and CloudTrail layer files from a directory in sorted order."""
    base = Path(input_dir)
    if not base.is_dir():
        raise FileNotFoundError(f"Telemetry directory not found: {base}")

    layers: dict[str, list[dict[str, Any]]] = {
        "tetragon_events": [],
        "k8s_events": [],
        "cloudtrail_mgmt_events": [],
        "cloudtrail_s3_events": [],
    }

    for path in sorted(base.iterdir()):
        if not path.is_file():
            continue
        lower = path.name.lower()
        if lower in {"custody-receipt.json", "expected-benchmarks.json", "benchmarks.json", "correlated.jsonl"}:
            continue
        if path.suffix not in {".json", ".jsonl"}:
            continue

        records = _load_json_or_jsonl_records(path)
        if "tetragon" in lower:
            layers["tetragon_events"].extend(records)
        elif "k8s" in lower or "kubernetes" in lower:
            layers["k8s_events"].extend(records)
        elif "s3" in lower and "cloudtrail" in lower:
            layers["cloudtrail_s3_events"].extend(records)
        elif "cloudtrail" in lower:
            for rec in records:
                if rec.get("eventSource") == "s3.amazonaws.com" and rec.get("eventName") in {
                    "GetObject",
                    "PutObject",
                    "HeadObject",
                    "ListObjectsV2",
                }:
                    layers["cloudtrail_s3_events"].append(rec)
                else:
                    layers["cloudtrail_mgmt_events"].append(rec)
    return layers


def correlate_directory(input_dir: Path | str, *, data_origin: str | None = None) -> list[dict[str, Any]]:
    """Correlate all supported telemetry files inside `input_dir`."""
    base = Path(input_dir)
    correlated_path = base / "correlated.jsonl"
    layers = load_layer_records(base)
    has_raw = any(layers.values())
    if not has_raw and correlated_path.is_file():
        events = read_jsonl(correlated_path, validate=True)
        events.sort(key=lambda e: (e["time"], e["source"], e["incident_id"], e["event_id"]))
        return events
    inferred_origin = data_origin
    if inferred_origin is None:
        receipt_path = base / "custody-receipt.json"
        if receipt_path.is_file():
            try:
                receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                cand = receipt.get("data_origin")
                if isinstance(cand, str) and cand in VALID_DATA_ORIGINS:
                    inferred_origin = cand
            except (OSError, ValueError):
                pass
    if inferred_origin is None and correlated_path.is_file():
        try:
            existing = read_jsonl(correlated_path, validate=True)
            if existing:
                cand = existing[0]["metadata"]["data_origin"]
                if cand in VALID_DATA_ORIGINS:
                    inferred_origin = cand
        except (OSError, SchemaValidationError, KeyError):
            pass
    return correlate_events(**layers, data_origin=inferred_origin)


def build_incident_timelines(events: Sequence[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group canonical events by incident_id with deterministic chronological ordering."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        grouped[str(event["incident_id"])].append(dict(event))
    return {
        inc_id: sorted(items, key=lambda e: (e["time"], e["source"], e["event_id"]))
        for inc_id, items in sorted(grouped.items())
    }


def write_correlated_jsonl(output_path: Path | str, events: Sequence[Mapping[str, Any]]) -> int:
    """Write validated canonical events sorted deterministically as JSONL."""
    ordered = sorted(events, key=lambda e: (e["time"], e["source"], e["incident_id"], e["event_id"]))
    return write_jsonl(output_path, ordered, validate=True, sort_keys=True)
