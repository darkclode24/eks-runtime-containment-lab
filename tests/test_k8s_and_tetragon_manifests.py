"""Manifest validation tests for Kubernetes YAML and Tetragon policies."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_yaml_docs(path: Path) -> list[dict]:
    raw = path.read_text(encoding="utf-8")
    docs = [doc for doc in yaml.safe_load_all(raw) if doc is not None]
    assert docs, f"Expected at least one YAML document in {path}"
    return docs


def test_all_yaml_files_parse_cleanly() -> None:
    yaml_files = sorted(
        [
            *REPO_ROOT.glob("app/**/k8s/*.yaml"),
            *REPO_ROOT.glob("k8s/tetragon/*.yaml"),
        ]
    )
    assert len(yaml_files) >= 8
    for path in yaml_files:
        _load_yaml_docs(path)


def test_victim_app_manifests_enforce_pod_identity_and_clusterip() -> None:
    ns_docs = _load_yaml_docs(REPO_ROOT / "app" / "victim" / "k8s" / "namespace.yaml")
    assert ns_docs[0]["kind"] == "Namespace"
    assert ns_docs[0]["metadata"]["name"] == "victim-app"

    sa_docs = _load_yaml_docs(REPO_ROOT / "app" / "victim" / "k8s" / "serviceaccount.yaml")
    sa = sa_docs[0]
    assert sa["kind"] == "ServiceAccount"
    assert sa["metadata"]["namespace"] == "victim-app"
    annotations = sa["metadata"].get("annotations") or {}
    assert "eks.amazonaws.com/role-arn" not in annotations

    dep_docs = _load_yaml_docs(REPO_ROOT / "app" / "victim" / "k8s" / "deployment.yaml")
    dep = next(d for d in dep_docs if d["kind"] == "Deployment")
    svc = next(d for d in dep_docs if d["kind"] == "Service")

    assert dep["metadata"]["namespace"] == "victim-app"
    assert dep["spec"]["replicas"] >= 2
    assert dep["spec"]["template"]["spec"]["serviceAccountName"] == "victim-app"
    container = dep["spec"]["template"]["spec"]["containers"][0]
    env_map = {e["name"]: e for e in container["env"]}
    for required in ("POD_UID", "POD_NAME", "POD_NAMESPACE", "ENABLE_LAB_RCE", "AWS_REGION", "BAIT_BUCKET_NAME"):
        assert required in env_map
    assert env_map["ENABLE_LAB_RCE"]["value"] == "true"
    assert env_map["AWS_REGION"]["value"] == "ap-southeast-3"

    assert svc["spec"]["type"] == "ClusterIP"


def test_watcher_rbac_is_namespace_scoped_and_least_privilege() -> None:
    rbac_docs = _load_yaml_docs(REPO_ROOT / "app" / "watcher" / "k8s" / "rbac.yaml")
    kinds = [d["kind"] for d in rbac_docs]
    assert "ClusterRole" not in kinds
    assert "ClusterRoleBinding" not in kinds
    assert "Role" in kinds
    assert "RoleBinding" in kinds

    sa = next(d for d in rbac_docs if d["kind"] == "ServiceAccount")
    assert sa["metadata"]["namespace"] == "victim-app"
    assert "eks.amazonaws.com/role-arn" not in (sa["metadata"].get("annotations") or {})

    role = next(d for d in rbac_docs if d["kind"] == "Role")
    assert role["metadata"]["namespace"] == "victim-app"
    rules_by_resource = {
        tuple(r["resources"]): sorted(r["verbs"])
        for r in role["rules"]
    }
    assert rules_by_resource == {
        ("pods",): ["delete", "get"],
        ("events",): ["create", "patch"],
    }

    dep = _load_yaml_docs(REPO_ROOT / "app" / "watcher" / "k8s" / "deployment.yaml")[0]
    assert dep["metadata"]["namespace"] == "victim-app"
    assert dep["spec"]["replicas"] == 1
    container = dep["spec"]["template"]["spec"]["containers"][0]
    assert container["volumeMounts"][0]["readOnly"] is True


def test_tetragon_policies_and_helm_values() -> None:
    tier1 = _load_yaml_docs(REPO_ROOT / "k8s" / "tetragon" / "tier1-container-escape.yaml")[0]
    assert tier1["apiVersion"] == "cilium.io/v1alpha1"
    assert tier1["kind"] == "TracingPolicyNamespaced"
    assert tier1["metadata"]["namespace"] == "victim-app"
    t1_hooks = {h["hook"] for h in tier1["spec"]["lsmhooks"]}
    assert {"sb_mount", "ptrace_access_check", "kernel_module_request", "file_open", "mmap_file"}.issubset(t1_hooks)
    for hook in tier1["spec"]["lsmhooks"]:
        for sel in hook["selectors"]:
            actions = {a["action"] for a in sel["matchActions"]}
            assert actions == {"Override", "Sigkill"}
            override = next(a for a in sel["matchActions"] if a["action"] == "Override")
            assert override["argError"] == -1

    tier2 = _load_yaml_docs(REPO_ROOT / "k8s" / "tetragon" / "tier2-credential-pivot.yaml")[0]
    assert tier2["apiVersion"] == "cilium.io/v1alpha1"
    assert tier2["kind"] == "TracingPolicyNamespaced"
    assert tier2["metadata"]["namespace"] == "victim-app"
    t2_hooks = {h["hook"] for h in tier2["spec"]["lsmhooks"]}
    assert t2_hooks == {"file_open", "mmap_file"}
    for hook in tier2["spec"]["lsmhooks"]:
        for sel in hook["selectors"]:
            actions = {a["action"] for a in sel["matchActions"]}
            assert actions == {"Post"}
            assert "matchBinaries" in sel
            token_vals = sel["matchArgs"][0]["values"]
            assert "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token" in token_vals

    helm_vals = _load_yaml_docs(REPO_ROOT / "k8s" / "tetragon" / "helm-values.yaml")[0]
    assert helm_vals["exportDirectory"] == "/var/run/cilium/tetragon"
    assert helm_vals["tetragon"]["enablePolicyFilter"] is True
    assert helm_vals["tetragon"]["enableProcessCred"] is True
    assert helm_vals["tetragon"]["enableProcessNs"] is True
    assert helm_vals["tetragon"]["exportFilename"] == "tetragon.log"
    assert helm_vals["export"]["mode"] == ""
    assert "cloudwatch" not in yaml.safe_dump(helm_vals).lower()


def test_phase2_files_contain_no_em_dashes() -> None:
    phase2_files = [
        *REPO_ROOT.glob("app/**/*"),
        *REPO_ROOT.glob("lambda/**/*"),
        *REPO_ROOT.glob("k8s/**/*"),
        REPO_ROOT / "tests" / "test_victim_app.py",
        REPO_ROOT / "tests" / "test_watcher.py",
        REPO_ROOT / "tests" / "test_lambda_revoker.py",
        REPO_ROOT / "tests" / "test_k8s_and_tetragon_manifests.py",
    ]
    offenders: list[str] = []
    for path in phase2_files:
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        if "\u2014" in path.read_text(encoding="utf-8"):
            offenders.append(str(path))
    assert offenders == [], f"Em dashes found in: {offenders}"
