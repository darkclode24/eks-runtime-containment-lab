<#
.SYNOPSIS
Run full offline Windows verification with zero AWS credentials, zero Docker, and zero WSL2.

.DESCRIPTION
Executes pytest, verifies the synthetic bundle and its benchmark expectations,
runs the non-interactive walkthrough CLI, and automatically verifies any live
evidence bundles under evidence/ that contain custody-receipt.json.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RepoRoot "src"
$SyntheticBundle = Join-Path $RepoRoot "tests\fixtures\synthetic\bundle"
$ExpectedBenchmarks = Join-Path $SyntheticBundle "expected-benchmarks.json"
$EvidenceRoot = Join-Path $RepoRoot "evidence"

function Invoke-VerifyStep {
    param(
        [string]$Label,
        [string]$Executable,
        [string[]]$Arguments
    )
    Write-Host ""
    Write-Host "=== $Label ==="
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Verification failed (exit code $LASTEXITCODE): $Label"
    }
}

$hadPythonPath = Test-Path Env:PYTHONPATH
$origPythonPath = if ($hadPythonPath) { $env:PYTHONPATH } else { $null }
$env:PYTHONPATH = if ([string]::IsNullOrWhiteSpace($origPythonPath)) { $SrcDir } else { "$SrcDir;$origPythonPath" }

Push-Location $RepoRoot
try {
    Invoke-VerifyStep -Label "1. Full pytest suite" -Executable "pytest" -Arguments @("-v")

    Invoke-VerifyStep -Label "2. Verify synthetic bundle integrity and secret scan" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "verify", $SyntheticBundle)

    Invoke-VerifyStep -Label "3. Recompute and verify synthetic benchmarks" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "benchmark", $SyntheticBundle, "--verify", $ExpectedBenchmarks)

    Invoke-VerifyStep -Label "4. Non-interactive 4-scenario walkthrough" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "--walkthrough", "--non-interactive")

    Write-Host ""
    Write-Host "=== 5. Verify live evidence bundles under evidence/ ==="
    $liveBundles = @()
    if (Test-Path $EvidenceRoot) {
        $liveBundles = @(Get-ChildItem -Path $EvidenceRoot -Directory | Where-Object {
            Test-Path (Join-Path $_.FullName "custody-receipt.json")
        })
    }

    if ($liveBundles.Count -eq 0) {
        Write-Host "No live evidence bundles with custody-receipt.json found under evidence/ (awaiting live AWS capture)."
    }
    else {
        foreach ($bundle in $liveBundles) {
            Invoke-VerifyStep -Label "Verify live bundle: $($bundle.Name)" `
                -Executable "python" `
                -Arguments @("-m", "lab_engine", "verify", $bundle.FullName)
        }
    }

    Write-Host ""
    Write-Host "Offline verification passed."
}
finally {
    Pop-Location
    if ($hadPythonPath) {
        $env:PYTHONPATH = $origPythonPath
    }
    else {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    }
}
