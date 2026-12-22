<#
.SYNOPSIS
Run paired bypass-vs-fix live experiments on the EKS Runtime Containment Lab.

.DESCRIPTION
Implements runbook steps for Scenarios 1 through 4 and live kube-system
false-positive tuning (coredns, aws-node, kube-proxy). In -DryRun mode, prints
the exact step plan and commands without calling kubectl, helm, terraform, or aws.
#>
[CmdletBinding()]
param(
    [string]$AwsProfile = "lab-eks-deployer",
    [string]$Region = "ap-southeast-3",
    [ValidateSet("all", "1", "2", "3", "4", "fp-tuning")]
    [string]$Scenario = "all",
    [ValidateSet("paired", "before_fix", "after_fix")]
    [string]$Mode = "paired",
    [string]$Namespace = "victim-app",
    [string]$BaitBucketName = "",
    [string]$OutputDir = "raw-evidence",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Tier1Policy = Join-Path $RepoRoot "k8s\tetragon\tier1-container-escape.yaml"
$Tier2Policy = Join-Path $RepoRoot "k8s\tetragon\tier2-credential-pivot.yaml"
$BucketArg = if ([string]::IsNullOrWhiteSpace($BaitBucketName)) { "<BAIT_BUCKET_NAME>" } else { $BaitBucketName }
$RunStamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$SessionDir = Join-Path $OutputDir "exp-$RunStamp"

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "=== $Title ==="
}

function Invoke-LabCommand {
    param(
        [string]$Description,
        [string]$Executable,
        [string[]]$Arguments
    )
    $rendered = "$Executable " + ($Arguments -join " ")
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Description"
        Write-Host "          $rendered"
        return
    }
    Write-Host "[RUN] $Description"
    Write-Host "      $rendered"
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $rendered"
    }
}

function Should-RunPhase {
    param([string]$Phase)
    if ($Mode -eq "paired") {
        return $true
    }
    return ($Mode -eq $Phase)
}

function Get-VictimPods {
    if ($DryRun) {
        return @("<VICTIM_POD_1>", "<VICTIM_POD_2>")
    }
    $raw = & kubectl get pods -n $Namespace -l "app.kubernetes.io/name=victim-app" -o jsonpath="{.items[*].metadata.name}"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list victim-app pods in namespace $Namespace."
    }
    $pods = @($raw -split "\s+" | Where-Object { $_ -ne "" })
    if ($pods.Count -lt 2) {
        throw "Expected at least 2 victim-app replicas for sibling non-impact proof; found $($pods.Count)."
    }
    return $pods
}

function Run-Scenario1 {
    Write-Section "Scenario 1: Tier 1 container escape (BPF LSM Override -EPERM + Sigkill)"
    $pods = Get-VictimPods
    $targetPod = $pods[0]

    if (Should-RunPhase "before_fix") {
        Write-Host "-- Phase: before_fix (without tier1-container-escape.yaml) --"
        Invoke-LabCommand -Description "Remove Tier 1 TracingPolicyNamespaced if present" `
            -Executable "kubectl" `
            -Arguments @("delete", "tracingpolicynamespaced", "tier1-container-escape", "-n", $Namespace, "--ignore-not-found=true")
        $escapeCmd = "cat /etc/shadow | head -n 1"
        $pyExec = "import json, urllib.request; b=json.dumps({'mode':'shell','command':'$escapeCmd'}).encode(); r=urllib.request.Request('http://127.0.0.1:8080/debug/exec', data=b, headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(r, timeout=10).read().decode())"
        Invoke-LabCommand -Description "Attempt sensitive file read via shell RCE (expected unblocked bypass)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $targetPod, "--", "python3", "-c", $pyExec)
    }

    if (Should-RunPhase "after_fix") {
        Write-Host "-- Phase: after_fix (with tier1-container-escape.yaml BPF LSM Override -EPERM + Sigkill) --"
        Invoke-LabCommand -Description "Apply namespace-scoped Tier 1 BPF LSM policy" `
            -Executable "kubectl" `
            -Arguments @("apply", "-f", $Tier1Policy)
        $escapeCmd = "cat /etc/shadow | head -n 1"
        $pyExec = "import json, urllib.request; b=json.dumps({'mode':'shell','command':'$escapeCmd'}).encode(); r=urllib.request.Request('http://127.0.0.1:8080/debug/exec', data=b, headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(r, timeout=10).read().decode())"
        Invoke-LabCommand -Description "Repeat escape attempt (expected -EPERM Override, Sigkill, exit code 137)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $targetPod, "--", "python3", "-c", $pyExec)
        Invoke-LabCommand -Description "Inspect container termination status (exit code 137)" `
            -Executable "kubectl" `
            -Arguments @("get", "pod", $targetPod, "-n", $Namespace, "-o", "jsonpath={.status.containerStatuses[0].lastState.terminated}")
        Invoke-LabCommand -Description "Verify Kubernetes Warning Event explaining exit code 137 is Tetragon BPF LSM (not OOMKill)" `
            -Executable "kubectl" `
            -Arguments @("get", "events", "-n", $Namespace, "--field-selector", "type=Warning,reason=TetragonTier1EscapeBlocked", "-o", "wide")
    }
}

function Run-Scenario2 {
    Write-Section "Scenario 2: Tier 2 Pod Identity credential pivot + sibling non-impact"
    $pods = Get-VictimPods
    $compromisedPod = $pods[0]
    $siblingPod = $pods[1]

    if (Should-RunPhase "before_fix") {
        Write-Host "-- Phase: before_fix (audit-only dry-run watcher, uncontained pivot) --"
        Invoke-LabCommand -Description "Apply Tier 2 alert-only policy (security_file_open and security_mmap_file)" `
            -Executable "kubectl" `
            -Arguments @("apply", "-f", $Tier2Policy)
        Invoke-LabCommand -Description "Set watcher deployment to DRY_RUN=true for baseline capture" `
            -Executable "kubectl" `
            -Arguments @("set", "env", "deployment/containment-watcher", "-n", $Namespace, "DRY_RUN=true")
        $pivotCmd = "cat /var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token | wc -c"
        $pyExec = "import json, urllib.request; b=json.dumps({'mode':'shell','command':'$pivotCmd'}).encode(); r=urllib.request.Request('http://127.0.0.1:8080/debug/exec', data=b, headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(r, timeout=10).read().decode())"
        Invoke-LabCommand -Description "Trigger shell-based Pod Identity token read on compromised replica" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $compromisedPod, "--", "python3", "-c", $pyExec)
    }

    if (Should-RunPhase "after_fix") {
        Write-Host "-- Phase: after_fix (parallel pod eviction + Lambda IAM revocation on aws:PrincipalTag/kubernetes-pod-uid) --"
        Invoke-LabCommand -Description "Enable live containment on watcher deployment (DRY_RUN=false)" `
            -Executable "kubectl" `
            -Arguments @("set", "env", "deployment/containment-watcher", "-n", $Namespace, "DRY_RUN=false")
        Invoke-LabCommand -Description "Apply Tier 2 alert-only policy" `
            -Executable "kubectl" `
            -Arguments @("apply", "-f", $Tier2Policy)
        $pivotCmd = "cat /var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token | wc -c"
        $pyExec = "import json, urllib.request; b=json.dumps({'mode':'shell','command':'$pivotCmd'}).encode(); r=urllib.request.Request('http://127.0.0.1:8080/debug/exec', data=b, headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(r, timeout=10).read().decode())"
        Invoke-LabCommand -Description "Trigger shell-based Pod Identity token read (triggers parallel delete_pod + Lambda revoker)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $compromisedPod, "--", "python3", "-c", $pyExec)
        Invoke-LabCommand -Description "Verify Warning Event carrying incident_id and pod_uid" `
            -Executable "kubectl" `
            -Arguments @("get", "events", "-n", $Namespace, "--field-selector", "type=Warning,reason=TetragonTier2CredentialPivot", "-o", "wide")
        Invoke-LabCommand -Description "Inspect single fixed-name inline Deny policy on lab-victim-app" `
            -Executable "aws" `
            -Arguments @("iam", "get-role-policy", "--profile", $AwsProfile, "--region", $Region, "--role-name", "lab-victim-app", "--policy-name", "lab-runtime-pod-uid-deny")
        Invoke-LabCommand -Description "Verify sibling-pod non-impact via healthy replica /benign?probe_aws=1 (expected HTTP 200)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $siblingPod, "--", "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/benign?probe_aws=1', timeout=10).read().decode())")
        Invoke-LabCommand -Description "Probe bait S3 object from healthy sibling (expected HTTP 200)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $siblingPod, "--", "python3", "-c", "import boto3; s3=boto3.client('s3', region_name='$Region'); print(s3.list_objects_v2(Bucket='$BucketArg', MaxKeys=1).get('KeyCount', 0))")
    }
}

function Run-Scenario3 {
    Write-Section "Scenario 3: aws:SourceVpce external replay block (t = 0 before IAM propagation)"
    if (Should-RunPhase "before_fix") {
        Write-Host "-- Phase: before_fix (enable_bait_source_vpce_policy=false) --"
        Invoke-LabCommand -Description "Disable aws:SourceVpce condition on bait bucket policy" `
            -Executable "terraform" `
            -Arguments @("-chdir=terraform/persistent", "apply", "-var=enable_bait_source_vpce_policy=false")
        Invoke-LabCommand -Description "Replay stolen session credentials from outside VPC against bait bucket (expected bypass HTTP 200 until IAM revocation propagates)" `
            -Executable "aws" `
            -Arguments @("s3api", "get-object", "--region", $Region, "--bucket", $BucketArg, "--key", "bait/canary.txt", "NUL")
    }

    if (Should-RunPhase "after_fix") {
        Write-Host "-- Phase: after_fix (enable_bait_source_vpce_policy=true) --"
        Invoke-LabCommand -Description "Enable aws:SourceVpce condition on bait bucket policy" `
            -Executable "terraform" `
            -Arguments @("-chdir=terraform/persistent", "apply", "-var=enable_bait_source_vpce_policy=true")
        Invoke-LabCommand -Description "Replay stolen session credentials from outside VPC (expected t = 0 HTTP 403 AccessDenied prior to IAM propagation)" `
            -Executable "aws" `
            -Arguments @("s3api", "get-object", "--region", $Region, "--bucket", $BucketArg, "--key", "bait/canary.txt", "NUL")
        Write-Host "NOTE: Record the external AccessDenied timestamp and verify CloudTrail S3 Data Event visibility lag (T2 - T1)."
    }
}

function Run-Scenario4 {
    Write-Section "Scenario 4: Honest documented bypass (in-process RCE + IAM propagation window)"
    $pods = Get-VictimPods
    $targetPod = $pods[0]
    $pyInProc = "import json, urllib.request; b=json.dumps({'mode':'in_process','action':'read_pod_identity_creds'}).encode(); r=urllib.request.Request('http://127.0.0.1:8080/debug/exec', data=b, headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(r, timeout=10).status)"

    if (Should-RunPhase "before_fix") {
        Write-Host "-- Phase: before_fix (in-process RCE evades binary-filtered Tetragon Tier 2 hook) --"
        Invoke-LabCommand -Description "Call POST /debug/exec with mode=in_process (reads Pod Identity creds without spawning /bin/sh)" `
            -Executable "kubectl" `
            -Arguments @("exec", "-n", $Namespace, $targetPod, "--", "python3", "-c", $pyInProc)
        Write-Host "EXPECTED: Tetragon tier2-credential-pivot emits zero alerts because the Python runtime is not in matchBinaries."
    }

    if (Should-RunPhase "after_fix") {
        Write-Host "-- Phase: after_fix (backstop verification: aws:SourceVpce + CloudTrail correlation) --"
        Invoke-LabCommand -Description "Verify aws:SourceVpce blocks external replay of in-process stolen creds at t = 0" `
            -Executable "aws" `
            -Arguments @("s3api", "get-object", "--region", $Region, "--bucket", $BucketArg, "--key", "bait/canary.txt", "NUL")
        Invoke-LabCommand -Description "Confirm CloudTrail records the API probe (sts:GetCallerIdentity / s3:GetObject) for out-of-band correlation" `
            -Executable "aws" `
            -Arguments @("cloudtrail", "lookup-events", "--profile", $AwsProfile, "--region", $Region, "--max-results", "10")
        Write-Host "NOTE: Document the IAM propagation race window (typically 5 to 60 seconds) and T2 - T1 CloudTrail lag."
    }
}

function Run-FpTuning {
    Write-Section "Live EKS system-pod false-positive tuning (coredns, aws-node, kube-proxy)"
    $systemApps = [ordered]@{
        "coredns"    = "kube-dns"
        "aws-node"   = "aws-node"
        "kube-proxy" = "kube-proxy"
    }

    Invoke-LabCommand -Description "List kube-system pods and restart counts" `
        -Executable "kubectl" `
        -Arguments @("get", "pods", "-n", "kube-system", "-o", "wide")

    foreach ($app in $systemApps.Keys) {
        $labelVal = $systemApps[$app]
        Invoke-LabCommand -Description "Check $app pod health and container restarts" `
            -Executable "kubectl" `
            -Arguments @("get", "pods", "-n", "kube-system", "-l", "k8s-app=$labelVal", "-o", "jsonpath={range .items[*]}{.metadata.name}{' restarts='}{.status.containerStatuses[0].restartCount}{' phase='}{.status.phase}{'\n'}{end}")
    }

    Invoke-LabCommand -Description "Confirm zero Warning Events from Tetragon containment targeting kube-system" `
        -Executable "kubectl" `
        -Arguments @("get", "events", "-n", "kube-system", "--field-selector", "type=Warning", "-o", "wide")

    Invoke-LabCommand -Description "Confirm watcher logs show zero containment actions against coredns, aws-node, or kube-proxy" `
        -Executable "kubectl" `
        -Arguments @("logs", "-n", $Namespace, "deployment/containment-watcher", "--tail=100")

    Invoke-LabCommand -Description "Confirm TracingPolicyNamespaced resources exist strictly in $Namespace" `
        -Executable "kubectl" `
        -Arguments @("get", "tracingpolicynamespaced", "--all-namespaces")
}

Write-Host "EKS Runtime Containment Lab - Paired Experiment Runner"
Write-Host "Profile=$AwsProfile Region=$Region Scenario=$Scenario Mode=$Mode Namespace=$Namespace DryRun=$DryRun"
Write-Host "Session output directory: $SessionDir"

if (-not $DryRun -and -not (Test-Path $SessionDir)) {
    New-Item -ItemType Directory -Path $SessionDir -Force | Out-Null
}

$selected = if ($Scenario -eq "all") { @("1", "2", "3", "4", "fp-tuning") } else { @($Scenario) }
foreach ($item in $selected) {
    switch ($item) {
        "1" { Run-Scenario1 }
        "2" { Run-Scenario2 }
        "3" { Run-Scenario3 }
        "4" { Run-Scenario4 }
        "fp-tuning" { Run-FpTuning }
    }
}

Write-Host ""
Write-Host "Experiment plan completed (DryRun=$DryRun)."
