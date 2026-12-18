"""Tests for benchmark recomputation, Real vs Mocked table, and Windows CLI subcommands."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from lab_engine.benchmark import (
    REAL_VS_MOCKED_CONTRACT,
    BenchmarkMismatchError,
    compute_bundle_benchmarks,
    render_real_vs_mocked_table,
    verify_benchmark_metrics,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC_BUNDLE = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "bundle"
RAW_SAMPLE_DIR = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "raw_sample"
VALID_CT_RECEIPT = (
    REPO_ROOT / "tests" / "fixtures" / "synthetic" / "negative_secrets" / "valid_cloudtrail_validation.txt"
)


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "lab_engine", *args],
        cwd=str(REPO_ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_compute_and_verify_bundle_benchmarks() -> None:
    expected = json.loads((SYNTHETIC_BUNDLE / "expected-benchmarks.json").read_text(encoding="utf-8"))
    actual = compute_bundle_benchmarks(SYNTHETIC_BUNDLE)
    verify_benchmark_metrics(expected, actual)

    assert actual["scenarios"]["tier2_credential_pivot"]["cloudtrail_lag_ms"] == 360000
    assert actual["scenarios"]["tier2_credential_pivot"]["iam_time_to_first_403_ms"] == 8500
    assert actual["scenarios"]["tier2_credential_pivot"]["sibling_pod_non_impact"]["proven"] is True
    assert actual["scenarios"]["scenario3_source_vpce_replay"]["iam_time_to_first_403_ms"] == 0
    assert actual["scenarios"]["scenario4_in_process_rce_bypass"]["t0_ebpf_detection"] is None
    assert actual["scenarios"]["scenario4_in_process_rce_bypass"]["cloudtrail_lag_ms"] == 480000

    tampered = json.loads(json.dumps(expected))
    tampered["scenarios"]["scenario3_source_vpce_replay"]["iam_time_to_first_403_ms"] = 5000
    with pytest.raises(BenchmarkMismatchError):
        verify_benchmark_metrics(tampered, actual)


def test_real_vs_mocked_contract_table() -> None:
    assert len(REAL_VS_MOCKED_CONTRACT) >= 5
    table = render_real_vs_mocked_table()
    assert "| Component |" in table
    assert "Tetragon eBPF" in table
    assert "aws:SourceVpce" in table
    assert "\u2014" not in table


def test_cli_walkthrough_and_all_subcommands(tmp_path: Path) -> None:
    # 1. Walkthrough (non-interactive)
    wt = _run_cli("--walkthrough", "--non-interactive")
    assert wt.returncode == 0, wt.stderr
    assert "[1/4]" in wt.stdout
    assert "[4/4]" in wt.stdout
    assert "Real vs Mocked Contract" in wt.stdout

    # 2. Verify synthetic bundle
    ver = _run_cli("verify", str(SYNTHETIC_BUNDLE))
    assert ver.returncode == 0, ver.stderr
    assert "VERIFIED:" in ver.stdout

    # 3. Scrub raw sample
    scrubbed_dir = tmp_path / "scrubbed_out"
    scr = _run_cli(
        "scrub",
        str(RAW_SAMPLE_DIR),
        str(scrubbed_dir),
        "--salt",
        "cli-test-salt",
        "--receipt",
        str(VALID_CT_RECEIPT),
    )
    assert scr.returncode == 0, scr.stderr
    assert "SCRUBBED:" in scr.stdout
    assert (scrubbed_dir / "custody-receipt.json").is_file()

    # Verify the freshly scrubbed output passes verify.
    ver_scrubbed = _run_cli("verify", str(scrubbed_dir))
    assert ver_scrubbed.returncode == 0, ver_scrubbed.stderr

    # Tamper with scrubbed file and ensure verify fails closed.
    tamper_target = scrubbed_dir / "tetragon.jsonl"
    tamper_target.write_text(tamper_target.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    ver_bad = _run_cli("verify", str(scrubbed_dir))
    assert ver_bad.returncode != 0
    assert "SHA-256 mismatch" in ver_bad.stderr

    # 4. Correlate
    corr_out = tmp_path / "correlated.jsonl"
    corr = _run_cli("correlate", str(SYNTHETIC_BUNDLE), "--output", str(corr_out))
    assert corr.returncode == 0, corr.stderr
    assert "CORRELATED:" in corr.stdout
    assert corr_out.is_file()

    # 5. Benchmark with verify and JSON output
    bench_out = tmp_path / "bench.json"
    bench = _run_cli(
        "benchmark",
        str(SYNTHETIC_BUNDLE),
        "--verify",
        str(SYNTHETIC_BUNDLE / "expected-benchmarks.json"),
        "--output",
        str(bench_out),
    )
    assert bench.returncode == 0, bench.stderr
    assert "Benchmark Summary" in bench.stdout
    assert bench_out.is_file()
