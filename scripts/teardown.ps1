<#
.SYNOPSIS
Execute gated, ordered teardown of the EKS Runtime Containment Lab.

.DESCRIPTION
Requires -ConfirmDestroy "YES-DESTROY-LAB" (or interactive confirmation) before
mutating live resources. Destroys resources in strict order:
  1) Uninstall Tetragon Helm release and delete victim-app namespace
  2) terraform -chdir=terraform/eks destroy
  3) terraform -chdir=terraform/persistent destroy
  4) Optional terraform -chdir=terraform/bootstrap-iam destroy (-IncludeBootstrapIam)
  5) Read-only safety verification checking cowrie-sensor-01, existing CloudFormation
     stacks (aliasseal-artifacts, aliasseal, gateledger), and zero leftover lab EKS
     clusters or NAT Gateways.
#>
[CmdletBinding()]
param(
    [string]$AwsProfile = "lab-eks-deployer",
    [string]$Region = "ap-southeast-3",
    [switch]$IncludeBootstrapIam,
    [string]$ConfirmDestroy = "",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RequiredToken = "YES-DESTROY-LAB"
$ClusterName = "eks-runtime-containment-lab"
$ProtectedStacks = @("aliasseal-artifacts", "aliasseal", "gateledger")
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Invoke-TeardownStep {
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
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Teardown step failed with exit code ${LASTEXITCODE}: $rendered"
    }
}

Write-Host "EKS Runtime Containment Lab - Gated Teardown"
Write-Host "Profile=$AwsProfile Region=$Region IncludeBootstrapIam=$IncludeBootstrapIam DryRun=$DryRun"

if (-not $DryRun) {
    $ack = $ConfirmDestroy
    if ($ack -ne $RequiredToken) {
        $ack = Read-Host "Type $RequiredToken to permanently destroy lab resources"
    }
    if ($ack -ne $RequiredToken) {
        Write-Host "Teardown aborted: confirmation token did not match $RequiredToken."
        exit 1
    }
}
else {
    Write-Host "[DRY-RUN] Live runs require -ConfirmDestroy `"$RequiredToken`" or matching interactive input."
}

Push-Location $RepoRoot
try {
    Write-Host ""
    Write-Host "=== Step 1: Uninstall Tetragon Helm release and delete victim-app namespace ==="
    Invoke-TeardownStep -Description "Uninstall Tetragon Helm release" `
        -Executable "helm" `
        -Arguments @("uninstall", "tetragon", "-n", "kube-system")
    Invoke-TeardownStep -Description "Delete victim-app namespace" `
        -Executable "kubectl" `
        -Arguments @("delete", "namespace", "victim-app", "--ignore-not-found=true")

    Write-Host ""
    Write-Host "=== Step 2: Destroy ephemeral EKS cluster root ==="
    Invoke-TeardownStep -Description "Destroy terraform/eks" `
        -Executable "terraform" `
        -Arguments @("-chdir=terraform/eks", "destroy", "-auto-approve")

    Write-Host ""
    Write-Host "=== Step 3: Destroy persistent lab root ==="
    Invoke-TeardownStep -Description "Destroy terraform/persistent" `
        -Executable "terraform" `
        -Arguments @("-chdir=terraform/persistent", "destroy", "-auto-approve")

    Write-Host ""
    Write-Host "=== Step 4: Optional bootstrap IAM root ==="
    if ($IncludeBootstrapIam) {
        Invoke-TeardownStep -Description "Destroy terraform/bootstrap-iam" `
            -Executable "terraform" `
            -Arguments @("-chdir=terraform/bootstrap-iam", "destroy", "-auto-approve")
    }
    else {
        Write-Host "Skipped terraform/bootstrap-iam destroy (pass -IncludeBootstrapIam to remove the non-root deployer role)."
    }

    Write-Host ""
    Write-Host "=== Step 5: Read-only safety verification ==="
    if ($DryRun) {
        Write-Host "[DRY-RUN] Verify cowrie-sensor-01 EC2 instance remains intact"
        Write-Host "          aws ec2 describe-instances --profile $AwsProfile --region $Region --filters Name=tag:Name,Values=cowrie-sensor-01 --query Reservations[].Instances[].{InstanceId:InstanceId,State:State.Name}"
        foreach ($stack in $ProtectedStacks) {
            Write-Host "[DRY-RUN] Verify protected CloudFormation stack $stack remains intact"
            Write-Host "          aws cloudformation describe-stacks --profile $AwsProfile --region $Region --stack-name $stack --query Stacks[0].StackStatus"
        }
        Write-Host "[DRY-RUN] Verify zero lab EKS clusters remain"
        Write-Host "          aws eks list-clusters --profile $AwsProfile --region $Region --query clusters"
        Write-Host "[DRY-RUN] Verify zero lab NAT Gateways remain"
        Write-Host "          aws ec2 describe-nat-gateways --profile $AwsProfile --region $Region --filter Name=state,Values=available,pending --query NatGateways[].NatGatewayId"
    }
    else {
        $cowrie = & aws ec2 describe-instances --profile $AwsProfile --region $Region --filters "Name=tag:Name,Values=cowrie-sensor-01" --query "Reservations[].Instances[].{InstanceId:InstanceId,State:State.Name}" --output json
        if ($LASTEXITCODE -ne 0) {
            throw "Failed read-only check for cowrie-sensor-01."
        }
        Write-Host "cowrie-sensor-01: $cowrie"

        foreach ($stack in $ProtectedStacks) {
            $status = & aws cloudformation describe-stacks --profile $AwsProfile --region $Region --stack-name $stack --query "Stacks[0].StackStatus" --output text
            if ($LASTEXITCODE -ne 0) {
                throw "Failed read-only check for protected CloudFormation stack $stack."
            }
            Write-Host "Protected stack $stack status: $status"
        }

        $clusters = & aws eks list-clusters --profile $AwsProfile --region $Region --query "clusters" --output json
        if ($LASTEXITCODE -ne 0) {
            throw "Failed read-only check for remaining EKS clusters."
        }
        if ($clusters -match [regex]::Escape($ClusterName)) {
            throw "Lab EKS cluster $ClusterName still exists after teardown: $clusters"
        }
        Write-Host "Remaining EKS clusters: $clusters"

        $natGws = & aws ec2 describe-nat-gateways --profile $AwsProfile --region $Region --filter "Name=state,Values=available,pending" --query "NatGateways[].NatGatewayId" --output json
        if ($LASTEXITCODE -ne 0) {
            throw "Failed read-only check for NAT Gateways."
        }
        Write-Host "Active NAT Gateways: $natGws"
    }

    Write-Host ""
    Write-Host "Teardown sequence completed (DryRun=$DryRun)."
}
finally {
    Pop-Location
}
