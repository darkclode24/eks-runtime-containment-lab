"""Tests for Phase 4 PowerShell scripts, documentation contracts, and evidence hygiene."""

from __future__ import annotations

from pathlib import Path
import json
import subprocess

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
DOCS_DIR = REPO_ROOT / "docs"
EVIDENCE_DIR = REPO_ROOT / "evidence"
EM_DASH = "\u2014"

EXPECTED_SCRIPTS = (
    "run-experiments.ps1",
    "capture-and-scrub.ps1",
    "verify-evidence.ps1",
    "scale-eks.ps1",
    "teardown.ps1",
)


def _run_ps(command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )


def _run_ps_file(script_name: str, extra_args: list[str]) -> subprocess.CompletedProcess[str]:
    script_path = SCRIPTS_DIR / script_name
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path), *extra_args],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )


@pytest.mark.parametrize("script_name", EXPECTED_SCRIPTS)
def test_powershell_script_ast_parses_cleanly(script_name: str) -> None:
    script_path = SCRIPTS_DIR / script_name
    assert script_path.is_file(), f"Missing script: {script_path}"
    escaped = str(script_path).replace("'", "''")
    ps_cmd = (
        "$tokens = $null; $errors = $null; "
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}', [ref]$tokens, [ref]$errors); "
        "if ($errors -and $errors.Count -gt 0) { "
        "$errors | ForEach-Object { Write-Error ($_.Extent.StartLineNumber.ToString() + ': ' + $_.Message) }; "
        "exit 1 }"
    )
    proc = _run_ps(ps_cmd)
    assert proc.returncode == 0, f"AST parse failed for {script_name}:\n{proc.stdout}\n{proc.stderr}"


def test_run_experiments_dry_run_exits_zero() -> None:
    proc = _run_ps_file("run-experiments.ps1", ["-Scenario", "all", "-Mode", "paired", "-DryRun"])
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    for marker in (
        "Scenario 1",
        "Scenario 2",
        "Scenario 3",
        "Scenario 4",
        "coredns",
        "aws-node",
        "kube-proxy",
        "aws:PrincipalTag/kubernetes-pod-uid",
        "aws:SourceVpce",
        "[DRY-RUN]",
    ):
        assert marker in proc.stdout, f"Missing expected marker in run-experiments dry-run: {marker}"


def test_teardown_dry_run_exits_zero() -> None:
    proc = _run_ps_file("teardown.ps1", ["-DryRun"])
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    for marker in (
        "YES-DESTROY-LAB",
        "helm uninstall tetragon",
        "terraform -chdir=terraform/eks destroy",
        "terraform -chdir=terraform/persistent destroy",
        "cowrie-sensor-01",
        "aliasseal-artifacts",
        "aliasseal",
        "gateledger",
    ):
        assert marker in proc.stdout, f"Missing expected marker in teardown dry-run: {marker}"


def test_capture_and_scrub_and_scale_dry_run_exit_zero() -> None:
    cap = _run_ps_file("capture-and-scrub.ps1", ["-RunId", "dryrun-check", "-DryRun"])
    assert cap.returncode == 0, f"capture-and-scrub stderr:\n{cap.stderr}"
    assert "validate-logs" in cap.stdout
    assert "LAB_SCRUB_SALT" in cap.stdout
    assert "live_aws" in cap.stdout

    scale = _run_ps_file("scale-eks.ps1", ["-DesiredSize", "0", "-DryRun"])
    assert scale.returncode == 0, f"scale-eks stderr:\n{scale.stderr}"
    assert "desiredSize=0" in scale.stdout


def test_evidence_dir_has_no_synthetic_json_or_jsonl() -> None:
    assert EVIDENCE_DIR.is_dir()
    assert (EVIDENCE_DIR / "README.md").is_file()
    for path in EVIDENCE_DIR.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in {".json", ".jsonl"}:
            continue
        receipt_path = path.parent / "custody-receipt.json"
        assert receipt_path.is_file(), (
            f"Unexpected data file in evidence/ without custody-receipt.json: {path}"
        )
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert receipt.get("data_origin") == "live_aws", (
            f"Non-live data_origin found in evidence/: {receipt_path}"
        )


def test_required_docs_and_sections_exist() -> None:
    readme = REPO_ROOT / "README.md"
    threat_model = DOCS_DIR / "threat-model-irsa-vs-pod-identity.md"
    evidence_readme = EVIDENCE_DIR / "README.md"

    assert readme.is_file()
    assert threat_model.is_file()
    assert evidence_readme.is_file()

    combined = "\n".join(
        [
            readme.read_text(encoding="utf-8"),
            threat_model.read_text(encoding="utf-8"),
            evidence_readme.read_text(encoding="utf-8"),
        ]
    )
    for required in (
        "Real vs Mocked",
        "aws:PrincipalTag/kubernetes-pod-uid",
        "aws:SourceVpce",
        "2027-01-05",
        "cowrie-sensor-01",
    ):
        assert required in combined, f"Missing required documentation phrase: {required}"


def test_zero_em_dashes_across_scripts_docs_evidence_and_readme() -> None:
    binary_suffixes = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".pdf"}
    targets: list[Path] = [REPO_ROOT / "README.md"]
    for directory in (SCRIPTS_DIR, DOCS_DIR, EVIDENCE_DIR):
        targets.extend(
            p for p in directory.rglob("*") if p.is_file() and p.suffix.lower() not in binary_suffixes
        )

    offenders: list[str] = []
    for path in sorted(targets):
        content = path.read_text(encoding="utf-8")
        if EM_DASH in content:
            offenders.append(str(path.relative_to(REPO_ROOT)))
    assert not offenders, f"Found em dash character in files: {offenders}"
