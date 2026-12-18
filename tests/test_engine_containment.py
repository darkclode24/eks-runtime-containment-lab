"""Tests for Tier 1 / Tier 2 containment engine, dry-run mode, and circuit breaker."""

from __future__ import annotations

import json
import re

import pytest

from lab_engine.containment import (
    DEFAULT_INLINE_POLICY_NAME,
    IAM_INLINE_POLICY_MAX_CHARS,
    CircuitBreaker,
    ContainmentEngine,
    PolicyLimitError,
    build_inline_deny_policy,
)
from lab_engine.incident import generate_incident_id
from lab_engine.schema import make_canonical_event


def _make_tet_event(
    *,
    pod_uid: str,
    pod_name: str,
    namespace: str = "victim-app",
    policy_name: str,
    hook: str,
    binary: str,
    parent_binary: str = "",
    file_path: str = "",
    event_type: str = "process_lsm",
    scenario: str = "",
    evasion_mode: str = "",
    role_arn: str = "arn:aws:iam::acct-0000aaaa1111:role/lab-victim-app",
    sdk_refresh: bool | None = None,
    time_iso: str = "2026-12-28T03:00:00.000Z",
) -> dict:
    inc_id = generate_incident_id(pod_uid, policy_name, time_iso, namespace=namespace)
    details = {"event_type": event_type, "hook": hook, "file_path": file_path}
    if scenario:
        details["scenario"] = scenario
    if evasion_mode:
        details["evasion_mode"] = evasion_mode
    if sdk_refresh is not None:
        details["sdk_refresh"] = sdk_refresh
    return make_canonical_event(
        time=time_iso,
        class_uid=1007,
        class_name="Process Activity",
        severity_id=5 if event_type == "process_lsm" else 4,
        activity_name=hook,
        source="tetragon",
        incident_id=inc_id,
        kubernetes_pod_uid=pod_uid,
        status="Blocked" if event_type == "process_lsm" else "Alert",
        data_origin="synthetic",
        actor={
            "namespace": namespace,
            "pod_name": pod_name,
            "binary": binary,
            "parent_binary": parent_binary,
            "role_arn": role_arn,
        },
        resource={"policy_name": policy_name, "file_path": file_path},
        details=details,
    )


def test_tier1_container_escape_blocks_with_exit_code_137_warning() -> None:
    engine = ContainmentEngine(dry_run=False)
    ev = _make_tet_event(
        pod_uid="pod-1111aaaa1111",
        pod_name="victim-app-7d8f9b6c5-t1",
        policy_name="tier1-container-escape",
        hook="security_sb_mount",
        binary="/bin/mount",
        event_type="process_lsm",
    )
    decision = engine.evaluate(ev)
    assert decision.tier == "tier1"
    assert decision.executed_actions == ["bpf_lsm_override_eperm", "sigkill", "emit_k8s_warning_event"]
    assert decision.lambda_payload is None
    assert decision.exit_code_note is not None
    assert "137" in decision.exit_code_note
    assert "not" in decision.exit_code_note.lower()
    assert "oomkill" in decision.exit_code_note.lower()
    assert decision.k8s_warning_event is not None
    assert decision.k8s_warning_event["metadata"]["annotations"]["lab.eks/incident-id"] == ev["incident_id"]
    assert decision.k8s_warning_event["exit_code"] == 137


def test_tier2_credential_pivot_triggers_parallel_evict_and_lambda_revoke() -> None:
    engine = ContainmentEngine(dry_run=False)
    ev = _make_tet_event(
        pod_uid="pod-2222bbbb2222",
        pod_name="victim-app-7d8f9b6c5-t2",
        policy_name="tier2-credential-pivot",
        hook="security_file_open",
        binary="/usr/bin/curl",
        parent_binary="/usr/local/bin/python3",
        file_path="/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
        event_type="process_kprobe",
        role_arn="arn:aws:iam::acct-0000aaaa1111:role/unrelated-admin-role",
    )
    decision = engine.evaluate(ev)
    assert decision.tier == "tier2"
    assert decision.executed_actions == ["evict_pod", "emit_k8s_warning_event", "invoke_lambda_revoker"]
    assert decision.lambda_payload is not None
    assert decision.lambda_payload["target_condition"] == "aws:PrincipalTag/kubernetes-pod-uid"
    assert decision.lambda_payload["inline_policy_name"] == DEFAULT_INLINE_POLICY_NAME
    assert decision.lambda_payload["role_arn"].endswith(":role/lab-victim-app")
    assert decision.iam_statement_sid is not None
    assert re.match(r"^[A-Za-z0-9]+$", decision.iam_statement_sid)


def test_allowlisted_system_workloads_and_sdk_refresh_are_benign() -> None:
    engine = ContainmentEngine(dry_run=False)
    for app in ("coredns-abc123", "aws-node-xyz99", "kube-proxy-001"):
        ev = _make_tet_event(
            pod_uid=f"pod-{app}",
            pod_name=app,
            namespace="kube-system",
            policy_name="tier2-credential-pivot",
            hook="security_file_open",
            binary="/usr/bin/curl",
            event_type="process_kprobe",
        )
        assert engine.evaluate(ev).tier == "benign"

    sdk_ev = _make_tet_event(
        pod_uid="pod-sdk-ok",
        pod_name="victim-app-healthy-1",
        policy_name="observe-token-access",
        hook="security_file_open",
        binary="/usr/local/bin/python3",
        file_path="/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
        event_type="process_kprobe",
        sdk_refresh=True,
    )
    decision = engine.evaluate(sdk_ev)
    assert decision.tier == "benign"
    assert decision.classification == "allowlisted_sdk_token_refresh"


def test_dry_run_mode_executes_nothing() -> None:
    engine = ContainmentEngine(dry_run=True)
    ev = _make_tet_event(
        pod_uid="pod-dry-1",
        pod_name="victim-app-dry",
        policy_name="tier2-credential-pivot",
        hook="security_file_open",
        binary="/bin/cat",
        file_path="/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
        event_type="process_kprobe",
    )
    decision = engine.evaluate(ev)
    assert decision.dry_run is True
    assert decision.executed_actions == []
    assert "audit_only" in decision.actions
    assert decision.lambda_payload is not None
    assert decision.lambda_payload["dry_run"] is True


def test_in_process_rce_bypass_observed() -> None:
    engine = ContainmentEngine(dry_run=True)
    ev = _make_tet_event(
        pod_uid="pod-rce-4",
        pod_name="victim-app-rce",
        policy_name="inprocess-rce-observed",
        hook="process_exec",
        binary="/usr/local/bin/python3",
        event_type="process_exec",
        scenario="scenario4_in_process_rce_bypass",
        evasion_mode="in_process_rce",
    )
    decision = engine.evaluate(ev)
    assert decision.tier == "bypass_observed"
    assert decision.lambda_payload is None


def test_circuit_breaker_rate_limit_bounded_list_and_policy_cap() -> None:
    cb = CircuitBreaker(max_revocations_per_minute=2, max_denied_uids=3)
    engine = ContainmentEngine(dry_run=False, circuit_breaker=cb)

    def eval_uid(uid: str, ts: float):
        ev = _make_tet_event(
            pod_uid=uid,
            pod_name=f"victim-{uid}",
            policy_name="tier2-credential-pivot",
            hook="security_file_open",
            binary="/usr/bin/curl",
            file_path="/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
            event_type="process_kprobe",
        )
        return engine.evaluate(ev, now_epoch=ts)

    assert eval_uid("pod-u1", 100.0).tier == "tier2"
    # Idempotent repeat of already denied UID does not trip rate limit.
    assert eval_uid("pod-u1", 101.0).tier == "tier2"
    assert eval_uid("pod-u2", 102.0).tier == "tier2"

    tripped = eval_uid("pod-u3", 110.0)
    assert tripped.tier == "blocked_by_circuit_breaker"
    assert tripped.circuit_breaker_tripped is True
    assert tripped.reason == "circuit_breaker_rate_limit"

    # After 60 seconds, sliding window clears and third UID succeeds.
    assert eval_uid("pod-u3", 170.0).tier == "tier2"

    # Fourth unique UID exceeds max_denied_uids=3.
    bounded = eval_uid("pod-u4", 250.0)
    assert bounded.tier == "blocked_by_circuit_breaker"
    assert bounded.reason == "circuit_breaker_max_denied_uids"

    assert cb.evict_oldest_uid() == "pod-u1"
    assert eval_uid("pod-u4", 251.0).tier == "tier2"

    policy = build_inline_deny_policy(["pod-u2", "pod-u3"])
    assert len(json.dumps(policy)) <= IAM_INLINE_POLICY_MAX_CHARS

    huge_uids = [f"pod-{'a' * 120}-{i}" for i in range(100)]
    with pytest.raises(PolicyLimitError):
        build_inline_deny_policy(huge_uids)
