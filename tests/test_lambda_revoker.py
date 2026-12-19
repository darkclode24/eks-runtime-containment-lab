"""Unit tests for the out-of-cluster Lambda IAM revoker (lambda/revoker/handler.py)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

from lab_engine.containment import DEFAULT_INLINE_POLICY_NAME, IAM_INLINE_POLICY_MAX_CHARS
from lab_engine.incident import iam_statement_sid

REPO_ROOT = Path(__file__).resolve().parents[1]
HANDLER_PATH = REPO_ROOT / "lambda" / "revoker" / "handler.py"


def _load_handler_module():
    spec = importlib.util.spec_from_file_location("revoker_handler_mod", HANDLER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FakeClientError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeIAMClient:
    """Stateful fake IAM client enforcing the 10,240-char inline policy limit."""

    def __init__(self) -> None:
        self.policies: dict[tuple[str, str], str] = {}
        self.put_calls = 0
        self.delete_calls = 0

    def get_role_policy(self, *, RoleName: str, PolicyName: str) -> dict:  # noqa: N803
        key = (RoleName, PolicyName)
        if key not in self.policies:
            raise FakeClientError("NoSuchEntity", f"Policy {PolicyName} not found on {RoleName}.")
        return {"RoleName": RoleName, "PolicyName": PolicyName, "PolicyDocument": self.policies[key]}

    def put_role_policy(self, *, RoleName: str, PolicyName: str, PolicyDocument: str) -> None:  # noqa: N803
        if len(PolicyDocument) > IAM_INLINE_POLICY_MAX_CHARS:
            raise FakeClientError("LimitExceeded", "Inline policy exceeds 10240 characters.")
        self.policies[(RoleName, PolicyName)] = PolicyDocument
        self.put_calls += 1

    def delete_role_policy(self, *, RoleName: str, PolicyName: str) -> None:  # noqa: N803
        key = (RoleName, PolicyName)
        if key not in self.policies:
            raise FakeClientError("NoSuchEntity", f"Policy {PolicyName} not found on {RoleName}.")
        del self.policies[key]
        self.delete_calls += 1


def _inc_payload(
    *,
    incident_id: str = "inc-0123456789ab",
    pod_uid: str = "pod-aaa111",
    role_name: str = "lab-victim-app",
    dry_run: bool = False,
) -> dict:
    return {
        "incident_id": incident_id,
        "kubernetes_pod_uid": pod_uid,
        "policy_name": "tier2-credential-pivot",
        "role_name": role_name,
        "dry_run": dry_run,
    }


def test_revoker_valid_idempotent_and_multi_uid_merge(monkeypatch) -> None:
    mod = _load_handler_module()
    monkeypatch.setenv("DRY_RUN", "false")
    iam = FakeIAMClient()
    state = mod.RevokerState()

    r1 = mod.lambda_handler(_inc_payload(incident_id="inc-111122223333", pod_uid="pod-uid-b"), None, iam_client=iam, state=state, now_epoch=100.0)
    assert r1["statusCode"] == 200
    b1 = json.loads(r1["body"])
    assert b1["status"] == "revoked"
    assert b1["inline_policy_name"] == DEFAULT_INLINE_POLICY_NAME
    assert b1["statement_sid"] == iam_statement_sid("inc-111122223333")
    stored = json.loads(iam.policies[("lab-victim-app", DEFAULT_INLINE_POLICY_NAME)])
    assert stored["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalTag/kubernetes-pod-uid"] == "pod-uid-b"
    assert stored["Statement"][0]["Effect"] == "Deny"
    assert stored["Statement"][0]["Action"] == "*"
    assert stored["Statement"][0]["Resource"] == "*"

    # Idempotent re-revocation does not rewrite policy or consume extra rate limit slots.
    r_dup = mod.lambda_handler(_inc_payload(incident_id="inc-111122223333", pod_uid="pod-uid-b"), None, iam_client=iam, state=state, now_epoch=101.0)
    assert r_dup["statusCode"] == 200
    assert json.loads(r_dup["body"])["status"] == "already_denied"
    assert iam.put_calls == 1
    assert len(state.timestamps) == 1

    # Second UID merges into the single fixed-name inline policy as a sorted list.
    r2 = mod.lambda_handler(
        {
            "incident_id": "inc-aaaabbbbcccc",
            "kubernetes_pod_uid": "pod-uid-a",
            "policy_name": "tier2-credential-pivot",
            "role_arn": "arn:aws:iam::111122223333:role/lab-victim-app",
        },
        None,
        iam_client=iam,
        state=state,
        now_epoch=102.0,
    )
    assert r2["statusCode"] == 200
    assert iam.put_calls == 2
    stored2 = json.loads(iam.policies[("lab-victim-app", DEFAULT_INLINE_POLICY_NAME)])
    assert stored2["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalTag/kubernetes-pod-uid"] == [
        "pod-uid-a",
        "pod-uid-b",
    ]


def test_revoker_rejects_non_victim_roles_and_bad_payloads() -> None:
    mod = _load_handler_module()
    iam = FakeIAMClient()
    state = mod.RevokerState()

    forbidden_inputs = [
        {"role_name": "AdministratorAccess"},
        {"role_name": "eks-node-group-role"},
        {"role_name": "other-lab-victim-app"},
        {"role_arn": "arn:aws:iam::111122223333:role/admin-role"},
        {"role_arn": "arn:aws:iam::111122223333:role/eks-cluster-role"},
        {"role_name": "lab-victim-a", "role_arn": "arn:aws:iam::111122223333:role/lab-victim-b"},
        {"action": "cleanup", "role_name": "eks-node-role", "reset": True},
    ]
    for extra in forbidden_inputs:
        payload = {**_inc_payload(), **extra}
        resp = mod.lambda_handler(payload, None, iam_client=iam, state=state, now_epoch=10.0)
        assert resp["statusCode"] == 403
        assert json.loads(resp["body"])["error"] == "forbidden_role_scope"
    assert iam.put_calls == 0

    bad_inc = mod.lambda_handler(_inc_payload(incident_id="bad-id"), None, iam_client=iam, state=state, now_epoch=10.0)
    assert bad_inc["statusCode"] == 400
    missing_uid = mod.lambda_handler(_inc_payload(pod_uid=""), None, iam_client=iam, state=state, now_epoch=10.0)
    assert missing_uid["statusCode"] == 400


def test_revoker_circuit_breaker_and_size_limit(monkeypatch) -> None:
    mod = _load_handler_module()
    monkeypatch.setenv("MAX_REVOCATIONS_PER_MINUTE", "2")
    monkeypatch.setenv("MAX_DENIED_UIDS", "3")
    iam = FakeIAMClient()
    state = mod.RevokerState()

    assert mod.lambda_handler(_inc_payload(pod_uid="u1"), None, iam_client=iam, state=state, now_epoch=100.0)["statusCode"] == 200
    assert mod.lambda_handler(_inc_payload(pod_uid="u2"), None, iam_client=iam, state=state, now_epoch=110.0)["statusCode"] == 200

    rate_trip = mod.lambda_handler(_inc_payload(pod_uid="u3"), None, iam_client=iam, state=state, now_epoch=120.0)
    assert rate_trip["statusCode"] == 429
    assert json.loads(rate_trip["body"])["error"] == "circuit_breaker_open"
    assert json.loads(rate_trip["body"])["reason"] == "rate_limit_exceeded"

    # After 60 seconds sliding window resets, 3rd UID succeeds.
    assert mod.lambda_handler(_inc_payload(pod_uid="u3"), None, iam_client=iam, state=state, now_epoch=170.0)["statusCode"] == 200

    # 4th unique UID hits MAX_DENIED_UIDS=3.
    max_trip = mod.lambda_handler(_inc_payload(pod_uid="u4"), None, iam_client=iam, state=state, now_epoch=250.0)
    assert max_trip["statusCode"] == 429
    assert json.loads(max_trip["body"])["reason"] == "max_denied_uids_exceeded"

    # Test strict 10,240-char limit BEFORE calling put_role_policy.
    monkeypatch.setenv("MAX_REVOCATIONS_PER_MINUTE", "100")
    monkeypatch.setenv("MAX_DENIED_UIDS", "200")
    iam_big = FakeIAMClient()
    state_big = mod.RevokerState()
    existing_huge = [f"pod-{'x' * 120}-{i}" for i in range(85)]
    _, huge_doc = mod._build_policy_json(existing_huge, "DenyPodInc0123456789ab")
    iam_big.policies[("lab-victim-app", DEFAULT_INLINE_POLICY_NAME)] = huge_doc
    size_trip = mod.lambda_handler(_inc_payload(pod_uid="pod-overflow"), None, iam_client=iam_big, state=state_big, now_epoch=10.0)
    assert size_trip["statusCode"] == 429
    assert json.loads(size_trip["body"])["reason"] == "policy_size_limit_exceeded"
    assert iam_big.put_calls == 0


def test_revoker_cleanup_single_uid_reset_and_dry_run(monkeypatch) -> None:
    mod = _load_handler_module()
    monkeypatch.setenv("DRY_RUN", "false")
    iam = FakeIAMClient()
    state = mod.RevokerState()

    # Dry-run makes zero mutations and leaves state timestamps untouched.
    dry_resp = mod.lambda_handler(_inc_payload(pod_uid="dry-uid", dry_run=True), None, iam_client=iam, state=state, now_epoch=100.0)
    assert dry_resp["statusCode"] == 200
    assert json.loads(dry_resp["body"])["dry_run"] is True
    assert iam.put_calls == 0
    assert state.timestamps == []

    # Cleanup on non-existent policy returns already_clean.
    clean_empty = mod.lambda_handler({"action": "cleanup", "role_name": "lab-victim-app", "reset": True}, None, iam_client=iam, state=state)
    assert clean_empty["statusCode"] == 200
    assert json.loads(clean_empty["body"])["status"] == "already_clean"

    # Populate two UIDs, remove one, then remove the last (triggers delete_role_policy).
    mod.lambda_handler(_inc_payload(pod_uid="u1"), None, iam_client=iam, state=state, now_epoch=100.0)
    mod.lambda_handler(_inc_payload(pod_uid="u2"), None, iam_client=iam, state=state, now_epoch=101.0)

    c1 = mod.lambda_handler({"action": "cleanup", "role_name": "lab-victim-app", "kubernetes_pod_uid": "u1"}, None, iam_client=iam, state=state)
    assert c1["statusCode"] == 200
    assert json.loads(c1["body"])["denied_uids"] == ["u2"]
    assert iam.delete_calls == 0

    c2 = mod.lambda_handler({"action": "cleanup", "role_name": "lab-victim-app", "kubernetes_pod_uid": "u2"}, None, iam_client=iam, state=state)
    assert c2["statusCode"] == 200
    assert json.loads(c2["body"])["status"] == "deleted"
    assert iam.delete_calls == 1

    # Full reset removes policy cleanly.
    mod.lambda_handler(_inc_payload(pod_uid="u3"), None, iam_client=iam, state=state, now_epoch=102.0)
    c_reset = mod.lambda_handler({"action": "cleanup", "role_name": "lab-victim-app", "reset": True}, None, iam_client=iam, state=state)
    assert c_reset["statusCode"] == 200
    assert json.loads(c_reset["body"])["status"] == "deleted"
    assert iam.delete_calls == 2
