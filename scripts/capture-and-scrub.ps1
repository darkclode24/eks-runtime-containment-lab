<#
.SYNOPSIS
Capture raw live AWS/EKS telemetry, validate CloudTrail logs, scrub secrets,
correlate events, recompute benchmarks, and verify chain of custody.

.DESCRIPTION
Writes raw un-scrubbed telemetry strictly under $RawRoot/$RunId/ (gitignored).
Requires $env:LAB_SCRUB_SALT to be set to a non-default salt before real capture.
Runs lab_engine scrub, correlate --data-origin live_aws, benchmark, and verify
(fail-closed gate) into $EvidenceRoot/$RunId/.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$RunId,
    [string]$AwsProfile = "lab-eks-deployer",
    [string]$Region = "ap-southeast-3",
    [string]$CloudTrailArn = "",
    [string]$CloudTrailBucket = "",
    [string]$TelemetryBucket = "",
    [string]$StartTimeUtc = "",
    [string]$EndTimeUtc = "",
    [string]$RawRoot = "raw-evidence",
    [string]$EvidenceRoot = "evidence",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$OfflineDefaultSalt = "lab-offline-deterministic-salt-v1"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RepoRoot "src"
$RawDir = Join-Path (Join-Path $RepoRoot $RawRoot) $RunId
$EvidenceDir = Join-Path (Join-Path $RepoRoot $EvidenceRoot) $RunId

$hadPythonPath = Test-Path Env:PYTHONPATH
$origPythonPath = if ($hadPythonPath) { $env:PYTHONPATH } else { $null }
$env:PYTHONPATH = if ([string]::IsNullOrWhiteSpace($origPythonPath)) { $SrcDir } else { "$SrcDir;$origPythonPath" }

function Invoke-Step {
    param(
        [string]$Description,
        [string]$Executable,
        [string[]]$Arguments,
        [string]$DisplayArgs = ""
    )
    $shown = if ($DisplayArgs -ne "") { "$Executable $DisplayArgs" } else { "$Executable " + ($Arguments -join " ") }
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description"
        Write-Host "          $shown"
        return
    }
    Write-Host "[RUN] $Description"
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed with exit code ${LASTEXITCODE}: $Description"
    }
}

Write-Host "EKS Runtime Containment Lab - Capture and Scrub Pipeline"
Write-Host "RunId=$RunId Profile=$AwsProfile Region=$Region DryRun=$DryRun"
Write-Host "RawDir=$RawDir"
Write-Host "EvidenceDir=$EvidenceDir"

# Enforce explicit non-default salt on live captures (never print the salt value).
$hasSalt = -not [string]::IsNullOrWhiteSpace($env:LAB_SCRUB_SALT)
$isDefaultSalt = $hasSalt -and ($env:LAB_SCRUB_SALT -eq $OfflineDefaultSalt)
if (-not $DryRun) {
    if (-not $hasSalt -or $isDefaultSalt) {
        throw "LAB_SCRUB_SALT must be set to a unique non-default secret value before scrubbing real AWS captures."
    }
    New-Item -ItemType Directory -Path $RawDir -Force | Out-Null
    New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
}
elseif (-not $hasSalt -or $isDefaultSalt) {
    Write-Host "[DRY-RUN] NOTE: LAB_SCRUB_SALT is unset or equals the offline default. Live runs will refuse to proceed until a unique LAB_SCRUB_SALT is set."
}

$TrailArnArg = if ([string]::IsNullOrWhiteSpace($CloudTrailArn)) { "<CLOUDTRAIL_ARN>" } else { $CloudTrailArn }
$CtBucketArg = if ([string]::IsNullOrWhiteSpace($CloudTrailBucket)) { "<CLOUDTRAIL_BUCKET>" } else { $CloudTrailBucket }
$TelBucketArg = if ([string]::IsNullOrWhiteSpace($TelemetryBucket)) { "<TELEMETRY_BUCKET>" } else { $TelemetryBucket }
$StartArg = if ([string]::IsNullOrWhiteSpace($StartTimeUtc)) { "<START_TIME_UTC>" } else { $StartTimeUtc }
$EndArg = if ([string]::IsNullOrWhiteSpace($EndTimeUtc)) { "<END_TIME_UTC>" } else { $EndTimeUtc }

$TetragonRaw = Join-Path $RawDir "tetragon.jsonl"
$K8sEventsRaw = Join-Path $RawDir "k8s_events.jsonl"
$CtMgmtRaw = Join-Path $RawDir "cloudtrail_mgmt.json"
$CtS3Raw = Join-Path $RawDir "cloudtrail_s3_data.json"
$CtLogsDir = Join-Path $RawDir "cloudtrail-s3-download"
$CtValidationPath = Join-Path $RawDir "cloudtrail-validation.txt"
$CorrelatedPath = Join-Path $EvidenceDir "correlated.jsonl"
$BenchmarksPath = Join-Path $EvidenceDir "expected-benchmarks.json"

# 1. Capture Tetragon JSONL logs from the cluster / telemetry archive.
if ($DryRun) {
    Write-Host "[DRY-RUN] Capture Tetragon JSONL to $TetragonRaw (from tetragon JSON log file or s3://$TelBucketArg)"
    Write-Host "          kubectl exec -n kube-system ds/tetragon -c tetragon -- cat /var/run/cilium/tetragon/tetragon.log"
    Write-Host "          aws s3 sync s3://$TelBucketArg/tetragon/$RunId/ $RawDir --profile $AwsProfile --region $Region"
}
else {
    if (-not [string]::IsNullOrWhiteSpace($TelemetryBucket)) {
        Invoke-Step -Description "Sync Tetragon telemetry archive from S3" `
            -Executable "aws" `
            -Arguments @("s3", "sync", "s3://$TelBucketArg/tetragon/$RunId/", $RawDir, "--profile", $AwsProfile, "--region", $Region)
    }
    if (-not (Test-Path $TetragonRaw)) {
        $tetOut = & kubectl exec -n kube-system ds/tetragon -c tetragon -- cat /var/run/cilium/tetragon/tetragon.log
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to collect Tetragon JSONL logs from /var/run/cilium/tetragon/tetragon.log."
        }
        [System.IO.File]::WriteAllLines($TetragonRaw, [string[]]$tetOut, (New-Object System.Text.UTF8Encoding($false)))
    }
}

# 2. Capture Kubernetes Warning Events as JSONL.
if ($DryRun) {
    Write-Host "[DRY-RUN] Capture K8s Warning Events from victim-app and kube-system to $K8sEventsRaw"
    Write-Host "          kubectl get events -n victim-app -o json"
}
else {
    $evJson = & kubectl get events -n victim-app -o json
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to collect Kubernetes events from victim-app."
    }
    $evObj = ($evJson -join "`n") | ConvertFrom-Json
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($item in $evObj.items) {
        $lines.Add(($item | ConvertTo-Json -Compress -Depth 12))
    }
    [System.IO.File]::WriteAllLines($K8sEventsRaw, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
}

# 3. Download CloudTrail management and S3 Data Events from CloudTrail S3 bucket.
Invoke-Step -Description "Sync raw CloudTrail logs from S3" `
    -Executable "aws" `
    -Arguments @("s3", "sync", "s3://$CtBucketArg/AWSLogs/", $CtLogsDir, "--profile", $AwsProfile, "--region", $Region)

if (-not $DryRun) {
    $mgmtEvents = & aws cloudtrail lookup-events --profile $AwsProfile --region $Region --start-time $StartArg --end-time $EndArg --output json
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to fetch CloudTrail management events via lookup-events."
    }
    [System.IO.File]::WriteAllText($CtMgmtRaw, ($mgmtEvents -join "`n"), (New-Object System.Text.UTF8Encoding($false)))
    if (-not (Test-Path $CtS3Raw)) {
        Write-Host "NOTE: Populate $CtS3Raw from extracted CloudTrail S3 Data Event .json.gz records under $CtLogsDir before scrubbing if S3 Data Events are included in this run."
    }
}
else {
    Write-Host "[DRY-RUN] Capture CloudTrail management events to $CtMgmtRaw"
    Write-Host "          aws cloudtrail lookup-events --profile $AwsProfile --region $Region --start-time $StartArg --end-time $EndArg --output json"
    Write-Host "[DRY-RUN] Extract scoped bait-bucket S3 Data Events from $CtLogsDir to $CtS3Raw"
}

# 4. Run aws cloudtrail validate-logs and save cloudtrail-validation.txt.
if ($DryRun) {
    Write-Host "[DRY-RUN] Validate CloudTrail log integrity and save receipt to $CtValidationPath"
    Write-Host "          aws cloudtrail validate-logs --profile $AwsProfile --region $Region --trail-arn $TrailArnArg --start-time $StartArg --end-time $EndArg"
}
else {
    Write-Host "[RUN] Validate CloudTrail log integrity"
    $valOut = & aws cloudtrail validate-logs --profile $AwsProfile --region $Region --trail-arn $TrailArnArg --start-time $StartArg --end-time $EndArg 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "aws cloudtrail validate-logs failed with exit code $LASTEXITCODE"
    }
    [System.IO.File]::WriteAllLines($CtValidationPath, [string[]]$valOut, (New-Object System.Text.UTF8Encoding($false)))
}

try {
    # 5. Scrub raw bundle with fail-closed secret detection and custody receipt.
    Invoke-Step -Description "Scrub raw telemetry and emit custody-receipt.json" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "scrub", $RawDir, $EvidenceDir, "--salt", $(if ($DryRun) { "<LAB_SCRUB_SALT>" } else { $env:LAB_SCRUB_SALT }), "--receipt", $CtValidationPath) `
        -DisplayArgs "-m lab_engine scrub $RawDir $EvidenceDir --salt <LAB_SCRUB_SALT> --receipt $CtValidationPath"

    # 6. Correlate scrubbed events into canonical OCSF-aligned JSONL tagged live_aws.
    Invoke-Step -Description "Correlate scrubbed telemetry into canonical JSONL (data_origin=live_aws)" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "correlate", $EvidenceDir, "--data-origin", "live_aws", "--output", $CorrelatedPath)

    # 7. Compute deterministic benchmark summary.
    Invoke-Step -Description "Compute deterministic benchmarks" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "benchmark", $EvidenceDir, "--output", $BenchmarksPath)

    # 8. Fail-closed verification gate.
    Invoke-Step -Description "Verify custody hashes, zero secret leaks, and benchmark determinism" `
        -Executable "python" `
        -Arguments @("-m", "lab_engine", "verify", $EvidenceDir)
}
finally {
    if ($hadPythonPath) {
        $env:PYTHONPATH = $origPythonPath
    }
    else {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Capture and scrub pipeline finished (DryRun=$DryRun)."
