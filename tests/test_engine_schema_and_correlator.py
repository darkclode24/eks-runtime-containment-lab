"""Tests for stdlib-only imports, canonical schema, incident IDs, and correlator."""

from __future__ import annotations

import ast
from pathlib import Path
import random
import re
import sys

import pytest

from lab_engine.correlator import (
    build_incident_timelines,
    correlate_directory,
    correlate_events,
    load_layer_records,
    write_correlated_jsonl,
)
from lab_engine.incident import generate_incident_id, iam_statement_sid, validate_incident_id
from lab_engine.schema import (
    SchemaValidationError,
    make_canonical_event,
    read_jsonl,
    validate_event,
    write_jsonl,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "lab_engine"
SYNTHETIC_BUNDLE = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "bundle"


def test_src_lab_engine_uses_only_python_stdlib() -> None:
    py_files = sorted(SRC_DIR.glob("*.py"))
    assert len(py_files) >= 8, "Expected all core engine modules under src/lab_engine/."

    stdlib = set(sys.stdlib_module_names)
    local_modules = {p.stem for p in py_files} | {"lab_engine"}

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in local_modules, (
                        f"Non-stdlib import {alias.name!r} in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    continue
                if node.module is None:
                    continue
                top = node.module.split(".")[0]
                assert top in stdlib or top in local_modules, (
                    f"Non-stdlib import {node.module!r} in {py_file.name}"
                )


def test_incident_id_and_iam_sid_determinism() -> None:
    inc_z = generate_incident_id("pod-abc123", "tier2-credential-pivot", "2026-12-28T03:10:00Z")
    inc_off = generate_incident_id(
        "pod-abc123", "tier2-credential-pivot", "2026-12-28T10:10:00+07:00", namespace="victim-app"
    )
    assert inc_z == inc_off
    assert re.match(r"^inc-[0-9a-f]{12}$", inc_z)
    assert validate_incident_id(inc_z) == inc_z

    sid = iam_statement_sid(inc_z)
    assert re.match(r"^[A-Za-z0-9]+$", sid)
    assert "-" not in sid
    assert "\u2014" not in sid

    with pytest.raises(ValueError):
        validate_incident_id("bad-id")


def test_schema_validation_and_jsonl_roundtrip(tmp_path: Path) -> None:
    inc_id = generate_incident_id("pod-1111aaaa1111", "tier1-container-escape", "2026-12-28T03:00:00.100Z")
    event = make_canonical_event(
        time="2026-12-28T03:00:00.100Z",
        class_uid=1007,
        class_name="Process Activity",
        severity_id=5,
        activity_name="security_sb_mount",
        source="tetragon",
        incident_id=inc_id,
        kubernetes_pod_uid="pod-1111aaaa1111",
        status="Blocked",
        data_origin="synthetic",
        actor={"namespace": "victim-app", "pod_name": "victim-1"},
        resource={"policy_name": "tier1-container-escape"},
        details={"action": "Override", "return_value": -1},
    )
    assert event["metadata"]["data_origin"] == "synthetic"

    out = tmp_path / "events.jsonl"
    assert write_jsonl(out, [event], validate=True) == 1
    loaded = read_jsonl(out, validate=True)
    assert loaded == [event]

    bad_origin = {**event, "metadata": {**event["metadata"], "data_origin": "unknown"}}
    with pytest.raises(SchemaValidationError):
        validate_event(bad_origin)

    missing_field = {k: v for k, v in event.items() if k != "incident_id"}
    with pytest.raises(SchemaValidationError):
        validate_event(missing_field)


def test_correlator_joins_all_layers_and_is_order_independent(tmp_path: Path) -> None:
    layers = load_layer_records(SYNTHETIC_BUNDLE)
    assert layers["tetragon_events"]
    assert layers["k8s_events"]
    assert layers["cloudtrail_mgmt_events"]
    assert layers["cloudtrail_s3_events"]

    baseline = correlate_events(**layers)
    baseline_file = tmp_path / "baseline.jsonl"
    write_correlated_jsonl(baseline_file, baseline)
    baseline_bytes = baseline_file.read_bytes()

    # Check Tier 2 cross-layer join shares one incident_id across Tetragon, K8s Warning, and CloudTrail.
    t2_events = [e for e in baseline if e["kubernetes_pod_uid"] == "pod-2222bbbb2222"]
    t2_sources = {e["source"] for e in t2_events}
    assert {"tetragon", "k8s_event", "cloudtrail_mgmt"} <= t2_sources
    assert len({e["incident_id"] for e in t2_events}) == 1

    # Check all required CloudTrail management APIs and S3 Data Event are represented.
    ct_activities = {e["activity_name"] for e in baseline if e["source"].startswith("cloudtrail")}
    assert {
        "sts:GetCallerIdentity",
        "kms:Decrypt",
        "secretsmanager:GetSecretValue",
        "iam:PutRolePolicy",
        "s3:GetObject",
    } <= ct_activities

    # Shuffle every layer and confirm byte-for-byte identical output.
    rng = random.Random(42)
    shuffled_layers = {k: list(v) for k, v in layers.items()}
    for items in shuffled_layers.values():
        rng.shuffle(items)
    shuffled = correlate_events(**shuffled_layers)
    shuffled_file = tmp_path / "shuffled.jsonl"
    write_correlated_jsonl(shuffled_file, shuffled)
    assert shuffled_file.read_bytes() == baseline_bytes

    timelines = build_incident_timelines(baseline)
    assert len(timelines) >= 4


def test_correlator_rejects_mixed_data_origins() -> None:
    with pytest.raises(SchemaValidationError, match="Mixed data_origin"):
        correlate_events(
            tetragon_events=[
                {
                    "data_origin": "synthetic",
                    "time": "2026-12-28T03:00:00Z",
                    "policy_name": "tier1-container-escape",
                    "kubernetes_pod_uid": "pod-1",
                },
                {
                    "data_origin": "live_aws",
                    "time": "2026-12-28T03:01:00Z",
                    "policy_name": "tier1-container-escape",
                    "kubernetes_pod_uid": "pod-2",
                },
            ]
        )


def test_correlate_directory_reads_synthetic_bundle() -> None:
    events = correlate_directory(SYNTHETIC_BUNDLE)
    assert len(events) >= 12
    assert all(e["metadata"]["data_origin"] == "synthetic" for e in events)


def test_correlator_backfills_pod_name_from_assumerole_tags() -> None:
    events = correlate_events(
        data_origin="live_aws",
        cloudtrail_mgmt_events=[
            {
                "data_origin": "live_aws",
                "eventTime": "2026-12-22T20:47:16Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "AssumeRole",
                "eventID": "evt-1",
                "kubernetes_pod_uid": "pod-sibling1234",
                "requestParameters": {
                    "tags": [
                        {"key": "kubernetes-pod-name", "value": "victim-app-55d9d77d48-tdh4n"},
                        {"key": "kubernetes-pod-uid", "value": "pod-sibling1234"},
                    ]
                },
                "role_kind": "sibling",
                "scenario": "identity_bootstrap",
            }
        ],
        cloudtrail_s3_events=[
            {
                "data_origin": "live_aws",
                "eventTime": "2026-12-22T20:47:16.465Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "eventID": "evt-2",
                "kubernetes_pod_uid": "pod-sibling1234",
                "requestParameters": {"bucketName": "lab-bait", "key": "bait/canary.txt"},
                "role_kind": "sibling",
                "scenario": "tier2_credential_pivot",
            }
        ],
    )
    assert len(events) == 2
    assert all(e["actor"]["pod_name"] == "victim-app-55d9d77d48-tdh4n" for e in events)
