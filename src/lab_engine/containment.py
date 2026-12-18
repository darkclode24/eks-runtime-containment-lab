"""Tier 1 / Tier 2 containment decision engine with dry-run and circuit breaker."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
import re
from typing import Any

from .incident import generate_incident_id, iam_statement_sid
from .schema import parse_iso_utc

SYSTEM_ALLOWLIST_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
SYSTEM_ALLOWLIST_APPS = frozenset(
    {
        "coredns",
        "aws-node",
        "kube-proxy",
        "eks-pod-identity-agent",
        "tetragon",
    }
)
ALLOWLISTED_SDK_BINARIES = frozenset(
    {
        "/usr/local/bin/python",
        "/usr/local/bin/python3",
        "/usr/bin/python3",
        "/app/victim",
    }
)
SUSPICIOUS_SHELL_BINARIES = frozenset(
    {
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/curl",
        "/usr/bin/wget",
        "/bin/cat",
        "/usr/bin/cat",
        "/usr/bin/env",
        "/usr/bin/python3-shell",
    }
)
TIER1_ESCAPE_HOOKS = frozenset(
    {
        "security_sb_mount",
        "security_ptrace_access_check",
        "security_task_fix_setuid",
        "security_bprm_check",
        "sys_unshare",
        "sys_setns",
        "__x64_sys_mount",
        "__x64_sys_ptrace",
    }
)
TIER2_TOKEN_HOOKS = frozenset({"security_file_open", "security_mmap_file"})
TOKEN_PATH_MARKER = "eks-pod-identity-token"

DEFAULT_INLINE_POLICY_NAME = "lab-runtime-pod-uid-deny"
IAM_INLINE_POLICY_MAX_CHARS = 10240

VICTIM_ROLE_ARN_RE = re.compile(
    r"^arn:aws(?:-[a-z0-9-]+)?:iam::(?:\d{12}|acct-[0-9a-f]{12}|REDACTED_ACCOUNT_ID):role/lab-victim-[A-Za-z0-9_.-]+$"
)


class PolicyLimitError(ValueError):
    """Raised when an inline IAM deny policy exceeds the 10,240-char limit."""


def build_inline_deny_policy(
    denied_uids: Sequence[str],
    *,
    statement_sid: str = "DenyCompromisedPodUids",
    max_chars: int = IAM_INLINE_POLICY_MAX_CHARS,
) -> dict[str, Any]:
    """Build a scoped IAM inline Deny policy conditioned on kubernetes-pod-uid."""
    cleaned_uids = sorted({uid.strip() for uid in denied_uids if isinstance(uid, str) and uid.strip()})
    if not cleaned_uids:
        raise ValueError("denied_uids must contain at least one non-empty pod UID.")
    condition_value: str | list[str] = cleaned_uids[0] if len(cleaned_uids) == 1 else cleaned_uids
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": statement_sid,
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "aws:PrincipalTag/kubernetes-pod-uid": condition_value,
                    }
                },
            }
        ],
    }
    serialized = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    if len(serialized) > max_chars:
        raise PolicyLimitError(
            f"Inline IAM policy length ({len(serialized)} chars) exceeds limit ({max_chars} chars)."
        )
    return policy


@dataclass
class CircuitBreaker:
    """Sliding 60s rate limiter and bounded denied-UID list for IAM revocation."""

    max_revocations_per_minute: int = 5
    max_denied_uids: int = 20
    max_policy_chars: int = IAM_INLINE_POLICY_MAX_CHARS
    timestamps: list[float] = field(default_factory=list)
    denied_uids: list[str] = field(default_factory=list)

    def _prune(self, now_epoch: float) -> None:
        cutoff = now_epoch - 60.0
        self.timestamps = [ts for ts in self.timestamps if ts >= cutoff]

    def can_revoke(self, pod_uid: str, now_epoch: float) -> tuple[bool, str]:
        """Check whether revoking `pod_uid` at `now_epoch` is permitted."""
        self._prune(now_epoch)
        if pod_uid in self.denied_uids:
            return True, "already_denied"
        if len(self.timestamps) >= self.max_revocations_per_minute:
            return False, "circuit_breaker_rate_limit"
        if len(self.denied_uids) >= self.max_denied_uids:
            return False, "circuit_breaker_max_denied_uids"
        candidate_uids = [*self.denied_uids, pod_uid]
        try:
            build_inline_deny_policy(candidate_uids, max_chars=self.max_policy_chars)
        except PolicyLimitError:
            return False, "circuit_breaker_policy_size_limit"
        return True, "allowed"

    def record_revocation(self, pod_uid: str, now_epoch: float) -> tuple[bool, str]:
        """Record a revocation attempt; returns (allowed, reason)."""
        allowed, reason = self.can_revoke(pod_uid, now_epoch)
        if not allowed:
            return False, reason
        if reason == "already_denied":
            return True, reason
        self.timestamps.append(now_epoch)
        self.denied_uids.append(pod_uid)
        return True, "revoked"

    def evict_oldest_uid(self) -> str | None:
        """Remove the oldest denied UID for cleanup between benchmark runs."""
        if not self.denied_uids:
            return None
        return self.denied_uids.pop(0)


@dataclass(frozen=True)
class ContainmentDecision:
    """Structured output of the containment decision engine."""

    incident_id: str
    tier: str
    classification: str
    kubernetes_pod_uid: str
    namespace: str
    pod_name: str
    policy_name: str
    dry_run: bool
    actions: list[str]
    executed_actions: list[str]
    exit_code_note: str | None
    k8s_warning_event: dict[str, Any] | None
    lambda_payload: dict[str, Any] | None
    iam_statement_sid: str | None
    circuit_breaker_tripped: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_system_allowlisted(namespace: str, pod_name: str) -> bool:
    if namespace in SYSTEM_ALLOWLIST_NAMESPACES:
        return True
    lower_pod = pod_name.lower()
    for app in SYSTEM_ALLOWLIST_APPS:
        if lower_pod == app or lower_pod.startswith(f"{app}-"):
            return True
    return False


class ContainmentEngine:
    """Separates Tier 1 escape, Tier 2 credential pivot, bypasses, and benign activity."""

    def __init__(
        self,
        *,
        dry_run: bool = False,
        circuit_breaker: CircuitBreaker | None = None,
        demo_namespace: str = "victim-app",
    ) -> None:
        self.dry_run = dry_run
        self.circuit_breaker = circuit_breaker if circuit_breaker is not None else CircuitBreaker()
        self.demo_namespace = demo_namespace

    def _build_warning_event(
        self,
        *,
        incident_id: str,
        namespace: str,
        pod_name: str,
        pod_uid: str,
        policy_name: str,
        reason: str,
        message: str,
        exit_code: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": "Warning",
            "reason": reason,
            "message": message,
            "metadata": {
                "namespace": namespace,
                "annotations": {
                    "lab.eks/incident-id": incident_id,
                    "lab.eks/policy-name": policy_name,
                    "lab.eks/dry-run": str(self.dry_run).lower(),
                },
            },
            "involvedObject": {
                "kind": "Pod",
                "namespace": namespace,
                "name": pod_name,
                "uid": pod_uid,
            },
        }
        if exit_code is not None:
            payload["exit_code"] = exit_code
        return payload

    def evaluate(
        self,
        event: Mapping[str, Any],
        *,
        now_epoch: float | None = None,
    ) -> ContainmentDecision:
        """Evaluate a canonical event and return a containment decision."""
        actor = event.get("actor") if isinstance(event.get("actor"), Mapping) else {}
        resource = event.get("resource") if isinstance(event.get("resource"), Mapping) else {}
        details = event.get("details") if isinstance(event.get("details"), Mapping) else {}

        namespace = str(actor.get("namespace") or self.demo_namespace)
        pod_name = str(actor.get("pod_name") or "unknown-pod")
        pod_uid = str(event.get("kubernetes_pod_uid") or "unknown-pod-uid")
        binary = str(actor.get("binary") or "")
        parent_binary = str(actor.get("parent_binary") or "")
        role_arn = str(actor.get("role_arn") or "arn:aws:iam::REDACTED_ACCOUNT_ID:role/lab-victim-app")
        policy_name = str(resource.get("policy_name") or "unknown-policy")
        file_path = str(resource.get("file_path") or details.get("file_path") or "")
        hook = str(details.get("hook") or event.get("activity_name") or "")
        event_type = str(details.get("event_type") or "")
        scenario = str(details.get("scenario") or "")
        evasion_mode = str(details.get("evasion_mode") or "")
        event_time = str(event.get("time") or "2026-01-01T00:00:00.000Z")

        incident_id = str(
            event.get("incident_id")
            or generate_incident_id(pod_uid, policy_name, event_time, namespace=namespace)
        )
        epoch = now_epoch if now_epoch is not None else parse_iso_utc(event_time).timestamp()

        # 1. Allowlisted system workloads (coredns, aws-node, kube-proxy, kube-system).
        if _is_system_allowlisted(namespace, pod_name):
            return ContainmentDecision(
                incident_id=incident_id,
                tier="benign",
                classification="allowlisted_system_workload",
                kubernetes_pod_uid=pod_uid,
                namespace=namespace,
                pod_name=pod_name,
                policy_name=policy_name,
                dry_run=self.dry_run,
                actions=["no_action"],
                executed_actions=[] if self.dry_run else ["no_action"],
                exit_code_note=None,
                k8s_warning_event=None,
                lambda_payload=None,
                iam_statement_sid=None,
                circuit_breaker_tripped=False,
                reason="allowlisted_system_workload",
            )

        # 2. Explicit in-process RCE honest bypass marker (Scenario 4).
        if scenario == "scenario4_in_process_rce_bypass" or evasion_mode == "in_process_rce":
            return ContainmentDecision(
                incident_id=incident_id,
                tier="bypass_observed",
                classification="in_process_rce_bypass",
                kubernetes_pod_uid=pod_uid,
                namespace=namespace,
                pod_name=pod_name,
                policy_name=policy_name,
                dry_run=self.dry_run,
                actions=["record_bypass_finding", "rely_on_source_vpce_and_cloudtrail_backstop"],
                executed_actions=[] if self.dry_run else ["record_bypass_finding"],
                exit_code_note=None,
                k8s_warning_event=self._build_warning_event(
                    incident_id=incident_id,
                    namespace=namespace,
                    pod_name=pod_name,
                    pod_uid=pod_uid,
                    policy_name=policy_name,
                    reason="InProcessRceBypassObserved",
                    message=(
                        f"incident_id={incident_id} policy={policy_name} "
                        "In-process RCE bypassed process-allowlist hooks; rely on aws:SourceVpce and CloudTrail."
                    ),
                ),
                lambda_payload=None,
                iam_statement_sid=None,
                circuit_breaker_tripped=False,
                reason="in_process_rce_bypasses_process_allowlist",
            )

        # 3. Tier 1 container escape (BPF LSM Override -EPERM + Sigkill).
        lower_policy = policy_name.lower()
        is_tier1 = (
            event_type == "process_lsm"
            or hook in TIER1_ESCAPE_HOOKS
            or lower_policy.startswith("tier1-")
            or "container-escape" in lower_policy
        )
        if is_tier1:
            exit_note = (
                "Exit code 137 is caused by Tetragon BPF LSM Override (-EPERM) plus Sigkill, "
                "not Kubernetes OOMKill."
            )
            planned = ["bpf_lsm_override_eperm", "sigkill", "emit_k8s_warning_event"]
            actions = ["audit_only", *[f"would_{a}" for a in planned]] if self.dry_run else planned
            executed = [] if self.dry_run else planned
            warning = self._build_warning_event(
                incident_id=incident_id,
                namespace=namespace,
                pod_name=pod_name,
                pod_uid=pod_uid,
                policy_name=policy_name,
                reason="TetragonTier1EscapeBlocked",
                message=(
                    f"incident_id={incident_id} policy={policy_name} "
                    "BPF LSM Override (-EPERM) and Sigkill stopped container escape; "
                    "exit code 137 is not OOMKill."
                ),
                exit_code=137,
            )
            return ContainmentDecision(
                incident_id=incident_id,
                tier="tier1",
                classification="container_escape",
                kubernetes_pod_uid=pod_uid,
                namespace=namespace,
                pod_name=pod_name,
                policy_name=policy_name,
                dry_run=self.dry_run,
                actions=actions,
                executed_actions=executed,
                exit_code_note=exit_note,
                k8s_warning_event=warning,
                lambda_payload=None,
                iam_statement_sid=None,
                circuit_breaker_tripped=False,
                reason="tier1_bpf_lsm_override_and_sigkill",
            )

        # 4. Tier 2 credential pivot on eks-pod-identity-token vs legitimate SDK refresh.
        touches_token = TOKEN_PATH_MARKER in file_path or TOKEN_PATH_MARKER in str(details.get("arguments") or "")
        is_sdk_refresh = (
            touches_token
            and binary in ALLOWLISTED_SDK_BINARIES
            and parent_binary not in SUSPICIOUS_SHELL_BINARIES
            and binary not in SUSPICIOUS_SHELL_BINARIES
            and not lower_policy.startswith("tier2-")
            and "credential-pivot" not in lower_policy
            and details.get("sdk_refresh") is True
        )
        if is_sdk_refresh or (
            touches_token
            and details.get("sdk_refresh") is not False
            and binary in ALLOWLISTED_SDK_BINARIES
            and parent_binary not in SUSPICIOUS_SHELL_BINARIES
            and not lower_policy.startswith("tier2-")
            and "credential-pivot" not in lower_policy
        ):
            return ContainmentDecision(
                incident_id=incident_id,
                tier="benign",
                classification="allowlisted_sdk_token_refresh",
                kubernetes_pod_uid=pod_uid,
                namespace=namespace,
                pod_name=pod_name,
                policy_name=policy_name,
                dry_run=self.dry_run,
                actions=["no_action"],
                executed_actions=[] if self.dry_run else ["no_action"],
                exit_code_note=None,
                k8s_warning_event=None,
                lambda_payload=None,
                iam_statement_sid=None,
                circuit_breaker_tripped=False,
                reason="legitimate_sdk_token_refresh",
            )

        is_tier2 = (
            (touches_token and (hook in TIER2_TOKEN_HOOKS or binary in SUSPICIOUS_SHELL_BINARIES))
            or lower_policy.startswith("tier2-")
            or "credential-pivot" in lower_policy
            or "pod-identity" in lower_policy
        )
        if is_tier2:
            if not VICTIM_ROLE_ARN_RE.match(role_arn):
                # Enforce narrow revoker target scope; never revoke non-lab-victim roles.
                role_arn = "arn:aws:iam::REDACTED_ACCOUNT_ID:role/lab-victim-app"

            sid = iam_statement_sid(incident_id)
            if self.dry_run:
                allowed, cb_reason = self.circuit_breaker.can_revoke(pod_uid, epoch)
            else:
                allowed, cb_reason = self.circuit_breaker.record_revocation(pod_uid, epoch)

            if not allowed:
                warning = self._build_warning_event(
                    incident_id=incident_id,
                    namespace=namespace,
                    pod_name=pod_name,
                    pod_uid=pod_uid,
                    policy_name=policy_name,
                    reason="ContainmentCircuitBreakerTripped",
                    message=(
                        f"incident_id={incident_id} policy={policy_name} "
                        f"IAM revocation halted by circuit breaker ({cb_reason})."
                    ),
                )
                return ContainmentDecision(
                    incident_id=incident_id,
                    tier="blocked_by_circuit_breaker",
                    classification="credential_pivot",
                    kubernetes_pod_uid=pod_uid,
                    namespace=namespace,
                    pod_name=pod_name,
                    policy_name=policy_name,
                    dry_run=self.dry_run,
                    actions=["halt_iam_revocation", "emit_k8s_warning_event"],
                    executed_actions=[] if self.dry_run else ["halt_iam_revocation", "emit_k8s_warning_event"],
                    exit_code_note=None,
                    k8s_warning_event=warning,
                    lambda_payload=None,
                    iam_statement_sid=None,
                    circuit_breaker_tripped=True,
                    reason=cb_reason,
                )

            planned = ["evict_pod", "emit_k8s_warning_event", "invoke_lambda_revoker"]
            actions = ["audit_only", *[f"would_{a}" for a in planned]] if self.dry_run else planned
            executed = [] if self.dry_run else planned
            warning = self._build_warning_event(
                incident_id=incident_id,
                namespace=namespace,
                pod_name=pod_name,
                pod_uid=pod_uid,
                policy_name=policy_name,
                reason="TetragonTier2CredentialPivotContained",
                message=(
                    f"incident_id={incident_id} policy={policy_name} "
                    f"Parallel pod eviction and Lambda IAM revocation scheduled for pod_uid={pod_uid}."
                ),
            )
            lambda_payload = {
                "incident_id": incident_id,
                "kubernetes_pod_uid": pod_uid,
                "namespace": namespace,
                "pod_name": pod_name,
                "policy_name": policy_name,
                "inline_policy_name": DEFAULT_INLINE_POLICY_NAME,
                "statement_sid": sid,
                "role_arn": role_arn,
                "target_condition": "aws:PrincipalTag/kubernetes-pod-uid",
                "dry_run": self.dry_run,
            }
            return ContainmentDecision(
                incident_id=incident_id,
                tier="tier2",
                classification="credential_pivot",
                kubernetes_pod_uid=pod_uid,
                namespace=namespace,
                pod_name=pod_name,
                policy_name=policy_name,
                dry_run=self.dry_run,
                actions=actions,
                executed_actions=executed,
                exit_code_note=None,
                k8s_warning_event=warning,
                lambda_payload=lambda_payload,
                iam_statement_sid=sid,
                circuit_breaker_tripped=False,
                reason=f"tier2_parallel_evict_and_lambda_revoke:{cb_reason}",
            )

        return ContainmentDecision(
            incident_id=incident_id,
            tier="benign",
            classification="unmatched_benign",
            kubernetes_pod_uid=pod_uid,
            namespace=namespace,
            pod_name=pod_name,
            policy_name=policy_name,
            dry_run=self.dry_run,
            actions=["no_action"],
            executed_actions=[] if self.dry_run else ["no_action"],
            exit_code_note=None,
            k8s_warning_event=None,
            lambda_payload=None,
            iam_statement_sid=None,
            circuit_breaker_tripped=False,
            reason="no_containment_rule_matched",
        )
