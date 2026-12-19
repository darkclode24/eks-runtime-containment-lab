"""In-cluster Tetragon watcher pod (under 150 lines, zero role-write access)."""
from __future__ import annotations

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib, json, os, ssl, sys, time
from types import SimpleNamespace
from typing import Any
from urllib.request import Request, urlopen

IGNORED_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
IGNORED_APPS = ("coredns", "aws-node", "kube-proxy")
TOKEN_MARKER = "eks-pod-identity-token"
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"


def _norm_utc_ms(ts: str) -> str:
    cleaned = ts.strip()
    dt = datetime.fromisoformat(cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned)
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{dt.microsecond // 1000:03d}Z"


def generate_incident_id(pod_uid: str, policy_name: str, detection_time_iso: str, namespace: str = "victim-app") -> str:
    """Compute canonical inc-<12hex> matching lab_engine.incident."""
    raw = "|".join([namespace.strip(), pod_uid.strip(), policy_name.strip(), _norm_utc_ms(detection_time_iso)])
    return f"inc-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _extract_event(raw: dict[str, Any]) -> dict[str, str] | None:
    for kind in ("process_lsm", "process_kprobe", "process_exec"):
        body = raw.get(kind)
        if isinstance(body, dict):
            pod = (body.get("process") or {}).get("pod") or {}
            return {
                "kind": kind, "policy_name": str(raw.get("policy_name") or body.get("policy_name") or ""),
                "time": str(raw.get("time") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")),
                "namespace": str(pod.get("namespace") or ""), "pod_name": str(pod.get("name") or ""),
                "pod_uid": str(pod.get("uid") or ""), "body_text": json.dumps(body, sort_keys=True),
            }
    return None


def _warning_event(ns: str, pod: str, uid: str, inc_id: str, policy: str, reason: str, msg: str) -> dict[str, Any]:
    now_z = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "apiVersion": "v1", "kind": "Event", "type": "Warning", "reason": reason, "message": msg,
        "firstTimestamp": now_z, "lastTimestamp": now_z,
        "metadata": {"generateName": f"{pod}-", "namespace": ns, "annotations": {"lab.eks/incident-id": inc_id, "lab.eks/policy-name": policy}},
        "involvedObject": {"kind": "Pod", "namespace": ns, "name": pod, "uid": uid},
    }


def make_default_k8s_client() -> SimpleNamespace:
    host, port = os.environ["KUBERNETES_SERVICE_HOST"], os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    with open(f"{SA_DIR}/token", encoding="utf-8") as fh:
        token = fh.read().strip()
    ctx = ssl.create_default_context(cafile=f"{SA_DIR}/ca.crt")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def _call(method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = Request(f"https://{host}:{port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(req, context=ctx, timeout=10) as resp: return json.loads(resp.read().decode("utf-8") or "{}")
        except Exception as exc:
            if method == "DELETE" and getattr(exc, "code", None) == 404: return {"status": "already_deleted"}
            raise

    return SimpleNamespace(
        delete_pod=lambda ns, name: _call("DELETE", f"/api/v1/namespaces/{ns}/pods/{name}"),
        create_event=lambda ns, body: _call("POST", f"/api/v1/namespaces/{ns}/events", body),
    )


def make_default_lambda_client(region: str = "ap-southeast-3") -> SimpleNamespace:
    import boto3
    client = boto3.client("lambda", region_name=region)
    return SimpleNamespace(
        invoke=lambda arn, payload: client.invoke(FunctionName=arn, InvocationType="RequestResponse", Payload=json.dumps(payload).encode("utf-8"))
    )


def process_event(
    raw: dict[str, Any], *, watch_namespace: str = "victim-app", revoker_lambda_arn: str = "",
    target_role_name: str = "lab-victim-app", dry_run: bool = False, k8s_client: Any = None, lambda_client: Any = None,
) -> dict[str, Any]:
    """Filter, classify, and dispatch Tier 1 or Tier 2 containment actions."""
    ev = _extract_event(raw)
    if ev is None:
        return {"status": "ignored", "reason": "unsupported_event"}
    ns, pod, uid, policy = ev["namespace"], ev["pod_name"], ev["pod_uid"], ev["policy_name"]
    if ns != watch_namespace or ns in IGNORED_NAMESPACES or any(pod == a or pod.startswith(f"{a}-") for a in IGNORED_APPS):
        return {"status": "ignored", "reason": "filtered_scope", "namespace": ns, "pod_name": pod}
    if not (pod and uid and policy):
        return {"status": "ignored", "reason": "missing_metadata"}
    inc_id = generate_incident_id(uid, policy, ev["time"], namespace=ns)
    is_tier2 = policy.startswith("tier2-") or TOKEN_MARKER in ev["body_text"]
    is_tier1 = not is_tier2 and (policy.startswith("tier1-") or ev["kind"] == "process_lsm")
    if not (is_tier1 or is_tier2):
        return {"status": "ignored", "reason": "non_matching_policy", "incident_id": inc_id}
    if is_tier1:
        msg = f"incident_id={inc_id} policy={policy} Exit code 137 is Tetragon BPF LSM Override/Sigkill (not OOMKill)."
        warn = _warning_event(ns, pod, uid, inc_id, policy, "TetragonTier1EscapeBlocked", msg)
        if not dry_run:
            k8s_client.create_event(ns, warn)
        return {"status": "handled", "tier": "tier1", "incident_id": inc_id, "dry_run": dry_run, "actions": [] if dry_run else ["emit_warning_event"], "warning_event": warn}
    msg = f"incident_id={inc_id} policy={policy} Parallel pod deletion and revoker invoke for pod_uid={uid}."
    warn = _warning_event(ns, pod, uid, inc_id, policy, "TetragonTier2CredentialPivot", msg)
    payload = {"incident_id": inc_id, "kubernetes_pod_uid": uid, "namespace": ns, "pod_name": pod, "policy_name": policy, "role_name": target_role_name, "dry_run": dry_run}
    if dry_run:
        return {"status": "handled", "tier": "tier2", "incident_id": inc_id, "dry_run": True, "actions": [], "planned_actions": ["delete_pod", "emit_warning_event", "invoke_lambda"], "warning_event": warn, "lambda_payload": payload}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(k8s_client.delete_pod, ns, pod), pool.submit(k8s_client.create_event, ns, warn), pool.submit(lambda_client.invoke, revoker_lambda_arn, payload)]
        results = [f.result() for f in futs]
    return {"status": "handled", "tier": "tier2", "incident_id": inc_id, "dry_run": False, "actions": ["delete_pod", "emit_warning_event", "invoke_lambda"], "warning_event": warn, "lambda_payload": payload, "results": results}


def run_stream(lines: Iterable[str], **kwargs: Any) -> list[dict[str, Any]]:
    """Process an iterable of Tetragon JSONL lines."""
    return [process_event(json.loads(line), **kwargs) for line in lines if line.strip()]


def _tail_file(path: str, follow: bool) -> Iterable[str]:
    while follow and not os.path.exists(path):
        time.sleep(0.2)
    with open(path, encoding="utf-8") as fh:
        if follow and os.environ.get("SEEK_END", "true").lower() == "true": fh.seek(0, os.SEEK_END)
        while (line := fh.readline()) or follow:
            yield line if line else (time.sleep(0.2) or "")


def main() -> None:
    dry = os.environ.get("DRY_RUN", "false").strip().lower() == "true"
    log_path, follow = os.environ.get("TETRAGON_LOG_PATH", "/var/run/cilium/tetragon/tetragon.log"), os.environ.get("FOLLOW", "true").strip().lower() == "true"
    opts = dict(
        watch_namespace=os.environ.get("WATCH_NAMESPACE", "victim-app"), revoker_lambda_arn=os.environ.get("REVOKER_LAMBDA_ARN", ""),
        target_role_name=os.environ.get("TARGET_ROLE_NAME", "lab-victim-app"), dry_run=dry,
        k8s_client=None if dry else make_default_k8s_client(),
        lambda_client=None if dry else make_default_lambda_client(os.environ.get("AWS_REGION", "ap-southeast-3")),
    )
    for line in (sys.stdin if log_path == "-" else _tail_file(log_path, follow)):
        if line.strip():
            print(json.dumps(process_event(json.loads(line), **opts), sort_keys=True, default=str), flush=True)


if __name__ == "__main__":
    main()
