"""Windows-friendly CLI for offline walkthrough, verification, scrubbing, and replay."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import sys
from typing import Any

from .benchmark import (
    BenchmarkMismatchError,
    compute_bundle_benchmarks,
    render_real_vs_mocked_table,
    verify_benchmark_metrics,
)
from .containment import CircuitBreaker, ContainmentEngine
from .correlator import correlate_directory, write_correlated_jsonl
from .schema import SchemaValidationError, read_jsonl
from .scrubber import (
    CustodyVerificationError,
    SecretLeakError,
    assert_no_secrets,
    scrub_directory,
    sha256_file,
    verify_cloudtrail_validation_receipt,
)

DEFAULT_OFFLINE_SALT = "lab-offline-deterministic-salt-v1"

SCENARIO_TITLES: dict[str, str] = {
    "tier1_container_escape": "Scenario 1: Tier 1 container escape (BPF LSM Override -EPERM + Sigkill)",
    "tier2_credential_pivot": "Scenario 2: Tier 2 Pod Identity credential pivot + sibling non-impact",
    "scenario3_source_vpce_replay": "Scenario 3: aws:SourceVpce external replay block (t = 0)",
    "scenario4_in_process_rce_bypass": "Scenario 4: In-process RCE honest bypass and IAM propagation window",
}


def _default_fixtures_dir() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "tests" / "fixtures" / "synthetic" / "bundle"


def _cmd_walkthrough(args: argparse.Namespace) -> int:
    bundle_dir = Path(args.fixtures_dir) if args.fixtures_dir else _default_fixtures_dir()
    if not bundle_dir.is_dir():
        print(f"ERROR: Walkthrough fixtures directory not found: {bundle_dir}", file=sys.stderr)
        return 1

    events = correlate_directory(bundle_dir)
    benchmarks = compute_bundle_benchmarks(bundle_dir)
    engine = ContainmentEngine(dry_run=True, circuit_breaker=CircuitBreaker())

    print("=== EKS Runtime Containment Lab: Offline Walkthrough ===")
    print(f"Bundle directory: {bundle_dir}")
    print(f"Data origin: {benchmarks['data_origin']}")
    print(f"Total correlated events: {benchmarks['total_events']}")
    print()

    for idx, scen_key in enumerate(
        (
            "tier1_container_escape",
            "tier2_credential_pivot",
            "scenario3_source_vpce_replay",
            "scenario4_in_process_rce_bypass",
        ),
        start=1,
    ):
        scen_events = [
            e
            for e in events
            if isinstance(e.get("details"), dict) and e["details"].get("scenario") == scen_key
        ]
        metrics = benchmarks["scenarios"].get(scen_key, {})
        print(f"[{idx}/4] {SCENARIO_TITLES[scen_key]}")
        print(f"  Events in scenario: {len(scen_events)}")
        if scen_events:
            print(f"  Sample incident_id: {scen_events[0]['incident_id']}")
            for ev in scen_events:
                if ev["source"] == "tetragon":
                    decision = engine.evaluate(ev)
                    print(
                        f"  Decision (dry_run=True): tier={decision.tier} "
                        f"classification={decision.classification} reason={decision.reason}"
                    )
                    if decision.exit_code_note:
                        print(f"  Note: {decision.exit_code_note}")
                    if decision.iam_statement_sid:
                        print(f"  IAM Statement Sid: {decision.iam_statement_sid}")
                    break
        print(f"  T0 eBPF detection: {metrics.get('t0_ebpf_detection')}")
        print(f"  T1 first malicious AWS API: {metrics.get('t1_first_malicious_aws_api')}")
        print(f"  T2 CloudTrail visibility: {metrics.get('t2_cloudtrail_visibility')}")
        print(f"  CloudTrail lag (ms): {metrics.get('cloudtrail_lag_ms')}")
        print(f"  IAM time to first 403 (ms): {metrics.get('iam_time_to_first_403_ms')}")
        sib = metrics.get("sibling_pod_non_impact") or {}
        if sib.get("checked"):
            print(
                f"  Sibling pod non-impact proven: {sib.get('proven')} "
                f"(statuses after 403: {sib.get('sibling_http_statuses_after_403')})"
            )
        print()
        if not args.non_interactive and idx < 4:
            input("Press Enter for next scenario...")

    print("=== Real vs Mocked Contract ===")
    print(render_real_vs_mocked_table())
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    bundle_dir = Path(args.bundle_dir)
    if not bundle_dir.is_dir():
        print(f"ERROR: Bundle directory not found: {bundle_dir}", file=sys.stderr)
        return 1

    # 1. Verify custody receipt hashes and CloudTrail receipt if present.
    receipt_path = bundle_dir / "custody-receipt.json"
    if receipt_path.is_file():
        with receipt_path.open("r", encoding="utf-8") as handle:
            receipt = json.load(handle)
        assert_no_secrets(receipt)
        post_hashes = receipt.get("post_scrub_sha256", {})
        if isinstance(post_hashes, dict):
            for filename, expected_hash in sorted(post_hashes.items()):
                target = bundle_dir / filename
                if not target.is_file():
                    print(f"ERROR: Missing file listed in custody receipt: {filename}", file=sys.stderr)
                    return 1
                actual_hash = sha256_file(target)
                if actual_hash != expected_hash:
                    print(f"ERROR: SHA-256 mismatch for {filename}", file=sys.stderr)
                    return 1
        ct_val = receipt.get("cloudtrail_validation", {})
        if isinstance(ct_val, dict) and ct_val.get("valid") is False:
            print("ERROR: CloudTrail validation marked invalid in custody receipt.", file=sys.stderr)
            return 1

    ct_txt = bundle_dir / "cloudtrail-validation.txt"
    if ct_txt.is_file():
        verify_cloudtrail_validation_receipt(ct_txt.read_text(encoding="utf-8"))

    # 2. Fail-closed secret scan across all JSON, JSONL, and text receipt files.
    for path in sorted(bundle_dir.iterdir()):
        if not path.is_file():
            continue
        if path.suffix == ".jsonl":
            records = read_jsonl(path, validate=(path.name == "correlated.jsonl"))
            assert_no_secrets(records)
        elif path.suffix == ".json":
            with path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
            assert_no_secrets(payload)
        elif path.suffix == ".txt":
            assert_no_secrets(path.read_text(encoding="utf-8"))

    # 3. Verify benchmark metrics if expected-benchmarks.json is present.
    expected_path = bundle_dir / "expected-benchmarks.json"
    actual_benchmarks = compute_bundle_benchmarks(bundle_dir)
    if expected_path.is_file():
        with expected_path.open("r", encoding="utf-8") as handle:
            expected_metrics = json.load(handle)
        verify_benchmark_metrics(expected_metrics, actual_benchmarks)

    print(
        f"VERIFIED: {bundle_dir} "
        f"(data_origin={actual_benchmarks['data_origin']}, events={actual_benchmarks['total_events']})"
    )
    return 0


def _cmd_scrub(args: argparse.Namespace) -> int:
    salt = args.salt or os.environ.get("LAB_SCRUB_SALT") or DEFAULT_OFFLINE_SALT
    if salt == DEFAULT_OFFLINE_SALT:
        print(
            "NOTE: Using default deterministic offline salt. Set --salt or LAB_SCRUB_SALT for real captures.",
            file=sys.stderr,
        )
    receipt = scrub_directory(
        args.input_dir,
        args.output_dir,
        salt=salt,
        cloudtrail_receipt_path=args.receipt,
    )
    print(
        f"SCRUBBED: {args.output_dir} "
        f"(files={len(receipt['post_scrub_sha256'])}, scrub_verified={receipt['scrub_verified']})"
    )
    return 0


def _cmd_correlate(args: argparse.Namespace) -> int:
    events = correlate_directory(args.input_dir, data_origin=args.data_origin)
    count = write_correlated_jsonl(args.output, events)
    print(f"CORRELATED: wrote {count} canonical events to {args.output}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    result = compute_bundle_benchmarks(args.bundle_dir)
    if args.verify:
        with Path(args.verify).open("r", encoding="utf-8") as handle:
            expected = json.load(handle)
        verify_benchmark_metrics(expected, result)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, sort_keys=True, indent=2, ensure_ascii=True)
            handle.write("\n")

    print(f"=== Benchmark Summary ({result['data_origin']}) ===")
    print(f"Total events: {result['total_events']}")
    for scen_name, metrics in sorted(result["scenarios"].items()):
        print(
            f"- {scen_name}: t0={metrics.get('t0_ebpf_detection')} "
            f"t1={metrics.get('t1_first_malicious_aws_api')} "
            f"t2={metrics.get('t2_cloudtrail_visibility')} "
            f"lag_ms={metrics.get('cloudtrail_lag_ms')} "
            f"first_403_ms={metrics.get('iam_time_to_first_403_ms')} "
            f"sibling_proven={(metrics.get('sibling_pod_non_impact') or {}).get('proven')}"
        )
    print()
    print(render_real_vs_mocked_table())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lab_engine",
        description="Offline correlation, chain-of-custody scrubbing, and benchmark engine.",
    )
    parser.add_argument(
        "--walkthrough",
        action="store_true",
        help="Run the 4-scenario interactive study walkthrough.",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Step through --walkthrough without waiting on stdin.",
    )
    parser.add_argument(
        "--fixtures-dir",
        default=None,
        help="Optional override path for --walkthrough fixtures.",
    )

    subparsers = parser.add_subparsers(dest="command")

    verify_p = subparsers.add_parser("verify", help="Verify custody hashes, secret scan, and benchmarks.")
    verify_p.add_argument("bundle_dir", help="Directory containing scrubbed evidence bundle.")

    scrub_p = subparsers.add_parser("scrub", help="Scrub raw telemetry with fail-closed secret checks.")
    scrub_p.add_argument("input_dir", help="Raw input directory.")
    scrub_p.add_argument("output_dir", help="Scrubbed output directory.")
    scrub_p.add_argument("--salt", default=None, help="HMAC-SHA256 pseudonymization salt.")
    scrub_p.add_argument("--receipt", default=None, help="Optional path to cloudtrail validate-logs output.")

    correlate_p = subparsers.add_parser("correlate", help="Correlate multi-layer telemetry to canonical JSONL.")
    correlate_p.add_argument("input_dir", help="Directory with Tetragon, K8s, and CloudTrail files.")
    correlate_p.add_argument("--output", required=True, help="Output canonical JSONL file path.")
    correlate_p.add_argument(
        "--data-origin",
        choices=("live_aws", "synthetic"),
        default=None,
        help="Explicit data_origin tag override.",
    )

    bench_p = subparsers.add_parser("benchmark", help="Compute deterministic benchmarks for a bundle.")
    bench_p.add_argument("bundle_dir", help="Directory containing telemetry bundle.")
    bench_p.add_argument("--verify", default=None, help="Expected benchmarks JSON to verify against.")
    bench_p.add_argument("--output", default=None, help="Optional path to write computed benchmark JSON.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.walkthrough:
            return _cmd_walkthrough(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "scrub":
            return _cmd_scrub(args)
        if args.command == "correlate":
            return _cmd_correlate(args)
        if args.command == "benchmark":
            return _cmd_benchmark(args)
        parser.print_help()
        return 0
    except (
        SchemaValidationError,
        SecretLeakError,
        CustodyVerificationError,
        BenchmarkMismatchError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
