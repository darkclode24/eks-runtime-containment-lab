"""Unit tests for the lean in-cluster watcher pod (app/watcher/watcher.py)."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import threading
from types import SimpleNamespace

from lab_engine.incident import generate_incident_id as engine_generate_incident_id

REPO_ROOT = Path(__file__).resolve().parents[1]
WATCHER_PATH = REPO_ROOT / "app" / "watcher" / "watcher.py"
REVOKER_ARN = "arn:aws:lambda:ap-southeast-3:111122223333:function:lab-iam-revoker"


def _load_watcher_module():
    spec = importlib.util.spec_from_file_location("watcher_mod", WATCHER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_watcher_line_count_and_zero_iam_usage() -> None:
    source = WATCHER_PATH.read_text(encoding="utf-8")
    line_count = len(source.splitlines())
    assert line_count < 150, f"watcher.py must be strictly under 150 lines, got {line_count}"

    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "iam" not in alias.name.lower()
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "iam" not in node.module.lower()
        if isinstance(node, ast.Call):
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    assert arg.value.lower() != "iam"


def test_watcher_incident_id_matches_lab_engine() -> None:
    watcher = _load_watcher_module()
    cases = [
        ("pod-1111aaaa1111", "tier1-container-escape", "2026-12-28T03:00:00.123999Z", "victim-app"),
        ("pod-2222bbbb2222", "tier2-credential-pivot", "2026-12-28T10:15:30.456+07:00", "victim-app"),
    ]
    for pod_uid, policy, ts, ns in cases:
        assert watcher.generate_incident_id(pod_uid, policy, ts, namespace=ns) == engine_generate_incident_id(
            pod_uid, policy, ts, namespace=ns
        )


def test_watcher_filters_system_namespaces_and_pods() -> None:
    watcher = _load_watcher_module()
    calls: list[str] = []
    k8s = SimpleNamespace(
        delete_pod=lambda ns, pod: calls.append(f"del:{ns}/{pod}"),
        create_event=lambda ns, body: calls.append(f"evt:{ns}"),
    )
    lam = SimpleNamespace(invoke=lambda arn, payload: calls.append(f"lam:{arn}"))

    ignored_events = [
        {"policy_name": "tier1-container-escape", "time": "2026-12-28T03:00:00Z", "process_lsm": {"process": {"pod": {"namespace": "kube-system", "name": "coredns-1234", "uid": "u1"}}}},
        {"policy_name": "tier2-credential-pivot", "time": "2026-12-28T03:00:00Z", "process_kprobe": {"process": {"pod": {"namespace": "victim-app", "name": "aws-node-abc", "uid": "u2"}}}},
        {"policy_name": "tier2-credential-pivot", "time": "2026-12-28T03:00:00Z", "process_kprobe": {"process": {"pod": {"namespace": "victim-app", "name": "kube-proxy-xyz", "uid": "u3"}}}},
        {"policy_name": "tier2-credential-pivot", "time": "2026-12-28T03:00:00Z", "process_kprobe": {"process": {"pod": {"namespace": "other-ns", "name": "victim-app-1", "uid": "u4"}}}},
    ]
    for raw in ignored_events:
        res = watcher.process_event(raw, k8s_client=k8s, lambda_client=lam, revoker_lambda_arn=REVOKER_ARN)
        assert res["status"] == "ignored"
    assert calls == []


def test_watcher_tier1_emits_warning_without_lambda_or_delete() -> None:
    watcher = _load_watcher_module()
    events_emitted: list[tuple[str, dict]] = []
    deleted: list[str] = []
    invoked: list[dict] = []

    k8s = SimpleNamespace(
        delete_pod=lambda ns, pod: deleted.append(f"{ns}/{pod}"),
        create_event=lambda ns, body: events_emitted.append((ns, body)),
    )
    lam = SimpleNamespace(invoke=lambda arn, payload: invoked.append(payload))

    raw = {
        "policy_name": "tier1-container-escape",
        "time": "2026-12-28T03:00:00.100Z",
        "process_lsm": {
            "action": "Override",
            "function_name": "security_sb_mount",
            "process": {
                "binary": "/bin/mount",
                "pod": {"namespace": "victim-app", "name": "victim-app-t1", "uid": "pod-1111aaaa1111"},
            },
        },
    }
    res = watcher.process_event(raw, k8s_client=k8s, lambda_client=lam, revoker_lambda_arn=REVOKER_ARN)
    expected_id = engine_generate_incident_id("pod-1111aaaa1111", "tier1-container-escape", "2026-12-28T03:00:00.100Z")
    assert res["status"] == "handled"
    assert res["tier"] == "tier1"
    assert res["incident_id"] == expected_id
    assert deleted == []
    assert invoked == []
    assert len(events_emitted) == 1
    ns, body = events_emitted[0]
    assert ns == "victim-app"
    assert body["type"] == "Warning"
    assert body["metadata"]["annotations"]["lab.eks/incident-id"] == expected_id
    assert body["metadata"]["annotations"]["lab.eks/policy-name"] == "tier1-container-escape"
    assert "137" in body["message"]
    assert "not OOMKill" in body["message"]


def test_watcher_tier2_runs_three_actions_in_parallel() -> None:
    watcher = _load_watcher_module()
    # Barrier(3) deadlocks unless delete_pod, create_event, and invoke run concurrently.
    barrier = threading.Barrier(3, timeout=3.0)
    recorded: dict[str, object] = {}
    lock = threading.Lock()

    def _delete_pod(ns: str, pod: str) -> str:
        barrier.wait()
        with lock:
            recorded["delete_pod"] = f"{ns}/{pod}"
        return "deleted"

    def _create_event(ns: str, body: dict) -> str:
        barrier.wait()
        with lock:
            recorded["create_event"] = (ns, body)
        return "event-created"

    def _invoke(arn: str, payload: dict) -> str:
        barrier.wait()
        with lock:
            recorded["invoke"] = (arn, payload)
        return "lambda-invoked"

    raw = {
        "policy_name": "tier2-credential-pivot",
        "time": "2026-12-28T03:10:00.000Z",
        "process_lsm": {
            "action": "Post",
            "args": [{"file_arg": {"path": "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"}}],
            "process": {
                "binary": "/usr/bin/curl",
                "pod": {"namespace": "victim-app", "name": "victim-app-t2", "uid": "pod-2222bbbb2222"},
            },
        },
    }
    res = watcher.process_event(
        raw,
        revoker_lambda_arn=REVOKER_ARN,
        target_role_name="lab-victim-app",
        k8s_client=SimpleNamespace(delete_pod=_delete_pod, create_event=_create_event),
        lambda_client=SimpleNamespace(invoke=_invoke),
    )
    expected_id = engine_generate_incident_id("pod-2222bbbb2222", "tier2-credential-pivot", "2026-12-28T03:10:00.000Z")
    assert res["status"] == "handled"
    assert res["tier"] == "tier2"
    assert res["incident_id"] == expected_id
    assert recorded["delete_pod"] == "victim-app/victim-app-t2"
    arn, payload = recorded["invoke"]  # type: ignore[misc]
    assert arn == REVOKER_ARN
    assert payload == {
        "incident_id": expected_id,
        "kubernetes_pod_uid": "pod-2222bbbb2222",
        "namespace": "victim-app",
        "pod_name": "victim-app-t2",
        "policy_name": "tier2-credential-pivot",
        "role_name": "lab-victim-app",
        "dry_run": False,
    }


def test_watcher_dry_run_skips_mutations() -> None:
    watcher = _load_watcher_module()
    mutated: list[str] = []
    k8s = SimpleNamespace(
        delete_pod=lambda ns, pod: mutated.append("delete"),
        create_event=lambda ns, body: mutated.append("event"),
    )
    lam = SimpleNamespace(invoke=lambda arn, payload: mutated.append("lambda"))

    stream_lines = [
        json.dumps(
            {
                "policy_name": "tier2-credential-pivot",
                "time": "2026-12-28T03:10:00.000Z",
                "process_kprobe": {
                    "process": {
                        "binary": "/bin/cat",
                        "pod": {"namespace": "victim-app", "name": "victim-app-dry", "uid": "pod-dry-1"},
                    }
                },
            }
        )
    ]
    outcomes = watcher.run_stream(
        stream_lines,
        revoker_lambda_arn=REVOKER_ARN,
        target_role_name="lab-victim-app",
        dry_run=True,
        k8s_client=k8s,
        lambda_client=lam,
    )
    assert len(outcomes) == 1
    assert outcomes[0]["dry_run"] is True
    assert outcomes[0]["actions"] == []
    assert outcomes[0]["lambda_payload"]["dry_run"] is True
    assert mutated == []
