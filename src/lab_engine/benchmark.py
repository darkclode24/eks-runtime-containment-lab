"""Deterministic benchmark recomputation and Real vs Mocked contract table."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .correlator import correlate_directory
from .schema import parse_iso_utc

REAL_VS_MOCKED_CONTRACT: tuple[dict[str, str], ...] = (
    {
        "component": "Tetragon eBPF / BPF LSM kernel telemetry",
        "live_aws": "Real on EKS AL2023 nodes (TracingPolicyNamespaced)",
        "windows_offline": "Replayed from JSONL bundles (no eBPF kernel on Windows)",
        "notes": "No Docker or WSL2 emulator used.",
    },
    {
        "component": "Kubernetes Warning Events",
        "live_aws": "Real K8s API events emitted by watcher pod",
        "windows_offline": "Replayed from scrubbed JSONL records",
        "notes": "Carries incident_id and explains Tier 1 exit code 137.",
    },
    {
        "component": "CloudTrail management and S3 Data Events",
        "live_aws": "Real dedicated CloudTrail trail with log file validation",
        "windows_offline": "Verified offline with validate-logs receipt and SHA-256",
        "notes": "Measures real T2 - T1 CloudTrail visibility lag.",
    },
    {
        "component": "IAM inline Deny (aws:PrincipalTag/kubernetes-pod-uid)",
        "live_aws": "Real out-of-cluster Lambda revoker on lab-victim-* roles",
        "windows_offline": "Deterministic Python policy builder and circuit breaker",
        "notes": "Enforces 10,240-char inline policy cap.",
    },
    {
        "component": "S3 Gateway Endpoint (aws:SourceVpce)",
        "live_aws": "Real USD 0 S3 Gateway Endpoint bucket policy denial",
        "windows_offline": "Recomputed from captured AccessDenied records (t = 0)",
        "notes": "Blocks external STS replay before IAM propagation.",
    },
    {
        "component": "Synthetic unit test fixtures",
        "live_aws": "Never placed in evidence/",
        "windows_offline": "Stored under tests/fixtures/synthetic/ with data_origin=synthetic",
        "notes": "Separated from live_aws captures.",
    },
)


class BenchmarkMismatchError(AssertionError):
    """Raised when recomputed metrics do not match expected benchmark values."""


def render_real_vs_mocked_table() -> str:
    """Render the explicit Real vs Mocked contract as a Markdown table."""
    lines = [
        "| Component | Live AWS (ap-southeast-3) | Windows offline replay | Notes |",
        "| --- | --- | --- | --- |",
    ]
    for row in REAL_VS_MOCKED_CONTRACT:
        lines.append(
            f"| {row['component']} | {row['live_aws']} | {row['windows_offline']} | {row['notes']} |"
        )
    return "\n".join(lines)


def _diff_ms(start_iso: str, end_iso: str) -> int:
    delta = (parse_iso_utc(end_iso) - parse_iso_utc(start_iso)).total_seconds() * 1000.0
    return int(round(delta))


def compute_incident_metrics(
    events: Sequence[Mapping[str, Any]],
    *,
    incident_id: str | None = None,
    compromised_pod_uid: str | None = None,
    sibling_pod_uid: str | None = None,
    scenario: str | None = None,
) -> dict[str, Any]:
    """Compute T0, T1, T2, CloudTrail lag, IAM time-to-first-403, and sibling non-impact."""
    scoped = [
        e for e in events if incident_id is None or e.get("incident_id") == incident_id
    ]
    scoped.sort(key=lambda e: (str(e.get("time", "")), str(e.get("source", "")), str(e.get("event_id", ""))))

    resolved_scenario = scenario
    data_origin = "synthetic"
    for e in scoped:
        meta = e.get("metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("data_origin"), str):
            data_origin = meta["data_origin"]
        det = e.get("details")
        if resolved_scenario is None and isinstance(det, Mapping) and isinstance(det.get("scenario"), str):
            resolved_scenario = det["scenario"]

    # Identify compromised and sibling pod UIDs when not explicitly passed.
    detected_compromised = compromised_pod_uid
    detected_sibling = sibling_pod_uid
    for e in scoped:
        det = e.get("details") if isinstance(e.get("details"), Mapping) else {}
        role_kind = det.get("role_kind")
        if role_kind == "sibling" and detected_sibling is None:
            detected_sibling = str(e.get("kubernetes_pod_uid"))
        elif role_kind == "compromised" and detected_compromised is None:
            detected_compromised = str(e.get("kubernetes_pod_uid"))

    if detected_compromised is None:
        for e in scoped:
            if e.get("source") == "tetragon":
                detected_compromised = str(e.get("kubernetes_pod_uid"))
                break
    if detected_compromised is None:
        for e in scoped:
            if e.get("status") == "Denied":
                detected_compromised = str(e.get("kubernetes_pod_uid"))
                break

    t0_ebpf: str | None = None
    t1_first_api: str | None = None
    t2_ct_visible: str | None = None
    iam_revocation_time: str | None = None
    first_403_time: str | None = None
    first_403_is_vpce = False

    for e in scoped:
        src = str(e.get("source") or "")
        ts = str(e.get("time") or "")
        pod_uid = str(e.get("kubernetes_pod_uid") or "")
        activity = str(e.get("activity_name") or "")
        status = str(e.get("status") or "")
        det = e.get("details") if isinstance(e.get("details"), Mapping) else {}
        http_status = det.get("http_status")

        if src == "tetragon" and t0_ebpf is None:
            # Do not count benign/system records as detection T0.
            if e.get("severity_id", 0) >= 4:
                t0_ebpf = ts

        if src in {"cloudtrail_mgmt", "cloudtrail_s3_data"}:
            if activity.endswith("PutRolePolicy") and iam_revocation_time is None:
                iam_revocation_time = ts
                continue
            is_compromised_actor = detected_compromised is None or pod_uid == detected_compromised
            if is_compromised_actor and det.get("role_kind") != "sibling":
                if t1_first_api is None:
                    t1_first_api = ts
                visible_ts = det.get("cloudtrail_visible_time")
                if t2_ct_visible is None and isinstance(visible_ts, str) and visible_ts:
                    t2_ct_visible = visible_ts
                is_denied = status == "Denied" or http_status == 403 or det.get("error_code") == "AccessDenied"
                if is_denied and first_403_time is None:
                    first_403_time = ts
                    if det.get("vpce_mismatch") is True:
                        first_403_is_vpce = True

    cloudtrail_lag_ms: int | None = None
    if t1_first_api is not None and t2_ct_visible is not None:
        cloudtrail_lag_ms = _diff_ms(t1_first_api, t2_ct_visible)

    iam_time_to_first_403_ms: int | None = None
    if resolved_scenario == "scenario3_source_vpce_replay" or (
        first_403_is_vpce and iam_revocation_time is None
    ):
        if first_403_time is not None:
            iam_time_to_first_403_ms = 0
    elif iam_revocation_time is not None and first_403_time is not None:
        delta = _diff_ms(iam_revocation_time, first_403_time)
        iam_time_to_first_403_ms = max(0, delta)

    # Sibling pod non-impact proof: healthy sibling succeeds (HTTP 200) AFTER compromised pod receives 403.
    sibling_statuses_after: list[int] = []
    sibling_post_403_time: str | None = None
    if detected_sibling is not None and first_403_time is not None:
        first_403_dt = parse_iso_utc(first_403_time)
        for e in events:
            if str(e.get("kubernetes_pod_uid")) != detected_sibling:
                continue
            if e.get("source") not in {"cloudtrail_mgmt", "cloudtrail_s3_data"}:
                continue
            ts = str(e.get("time") or "")
            if parse_iso_utc(ts) <= first_403_dt:
                continue
            det = e.get("details") if isinstance(e.get("details"), Mapping) else {}
            http_status = det.get("http_status")
            if isinstance(http_status, int):
                sibling_statuses_after.append(http_status)
                if http_status == 200 and sibling_post_403_time is None:
                    sibling_post_403_time = ts

    sibling_proven = (
        detected_sibling is not None
        and first_403_time is not None
        and 200 in sibling_statuses_after
        and 403 not in sibling_statuses_after
    )
    sibling_proof = {
        "checked": detected_sibling is not None,
        "sibling_pod_uid": detected_sibling,
        "compromised_first_403_time": first_403_time,
        "sibling_post_403_success_time": sibling_post_403_time,
        "sibling_http_statuses_after_403": sibling_statuses_after,
        "sibling_success_after_compromised_403": 200 in sibling_statuses_after,
        "proven": sibling_proven,
    }

    return {
        "incident_id": incident_id,
        "scenario": resolved_scenario or "unclassified",
        "data_origin": data_origin,
        "compromised_pod_uid": detected_compromised,
        "t0_ebpf_detection": t0_ebpf,
        "t1_first_malicious_aws_api": t1_first_api,
        "t2_cloudtrail_visibility": t2_ct_visible,
        "cloudtrail_lag_ms": cloudtrail_lag_ms,
        "iam_revocation_time": iam_revocation_time,
        "iam_time_to_first_403_ms": iam_time_to_first_403_ms,
        "sibling_pod_non_impact": sibling_proof,
    }


def compute_bundle_benchmarks(bundle_dir: Path | str) -> dict[str, Any]:
    """Compute deterministic benchmarks for every scenario inside a telemetry bundle."""
    events = correlate_directory(bundle_dir)
    by_scenario: dict[str, list[dict[str, Any]]] = defaultdict(list)
    data_origin = "synthetic"
    for event in events:
        meta = event.get("metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("data_origin"), str):
            data_origin = meta["data_origin"]
        det = event.get("details") if isinstance(event.get("details"), Mapping) else {}
        scen = str(det.get("scenario") or "unclassified")
        by_scenario[scen].append(event)

    # Collect global sibling events so Tier 2 proof can correlate across incident IDs if separate.
    all_sibling_events = [
        e
        for e in events
        if isinstance(e.get("details"), Mapping) and e["details"].get("role_kind") == "sibling"
    ]

    scenarios_out: dict[str, dict[str, Any]] = {}
    for scen in sorted(by_scenario):
        if scen in {"system_benign", "unclassified"}:
            continue
        scen_events = list(by_scenario[scen])
        sibling_uid: str | None = None
        if scen == "tier2_credential_pivot":
            combined = [*scen_events, *[e for e in all_sibling_events if e not in scen_events]]
            for e in all_sibling_events:
                sibling_uid = str(e.get("kubernetes_pod_uid"))
                break
            scenarios_out[scen] = compute_incident_metrics(
                combined,
                scenario=scen,
                sibling_pod_uid=sibling_uid,
            )
        else:
            scenarios_out[scen] = compute_incident_metrics(scen_events, scenario=scen)

    return {
        "data_origin": data_origin,
        "total_events": len(events),
        "scenarios": scenarios_out,
        "real_vs_mocked": list(REAL_VS_MOCKED_CONTRACT),
    }


def _compare_metric_dicts(prefix: str, expected: Mapping[str, Any], actual: Mapping[str, Any], diffs: list[str]) -> None:
    keys_to_check = (
        "t0_ebpf_detection",
        "t1_first_malicious_aws_api",
        "t2_cloudtrail_visibility",
        "cloudtrail_lag_ms",
        "iam_revocation_time",
        "iam_time_to_first_403_ms",
    )
    for key in keys_to_check:
        if key in expected and expected[key] != actual.get(key):
            diffs.append(f"{prefix}{key}: expected={expected[key]!r} actual={actual.get(key)!r}")
    if "sibling_pod_non_impact" in expected:
        exp_sib = expected["sibling_pod_non_impact"]
        act_sib = actual.get("sibling_pod_non_impact") or {}
        if isinstance(exp_sib, Mapping) and "proven" in exp_sib:
            if exp_sib["proven"] != act_sib.get("proven"):
                diffs.append(
                    f"{prefix}sibling_pod_non_impact.proven: expected={exp_sib['proven']!r} actual={act_sib.get('proven')!r}"
                )


def verify_benchmark_metrics(expected: Mapping[str, Any], actual: Mapping[str, Any]) -> None:
    """Raise BenchmarkMismatchError if recomputed metrics diverge from expected values."""
    diffs: list[str] = []
    if "scenarios" in expected and isinstance(expected["scenarios"], Mapping):
        actual_scenarios = actual.get("scenarios") if isinstance(actual.get("scenarios"), Mapping) else {}
        for scen_name, exp_scen in sorted(expected["scenarios"].items()):
            act_scen = actual_scenarios.get(scen_name)
            if not isinstance(act_scen, Mapping):
                diffs.append(f"scenarios.{scen_name}: missing in actual metrics")
                continue
            if isinstance(exp_scen, Mapping):
                _compare_metric_dicts(f"scenarios.{scen_name}.", exp_scen, act_scen, diffs)
    else:
        _compare_metric_dicts("", expected, actual, diffs)

    if diffs:
        raise BenchmarkMismatchError("Benchmark mismatch: " + "; ".join(diffs))
