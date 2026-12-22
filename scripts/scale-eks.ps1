<#
.SYNOPSIS
Scale the EKS managed node group down to 0 overnight or back up for active sessions.

.DESCRIPTION
Calls aws eks update-nodegroup-config against the ephemeral lab cluster
node group (minSize=0, maxSize=2, desiredSize=0|1|2) to minimize EC2 spend.
#>
[CmdletBinding()]
param(
    [string]$AwsProfile = "lab-eks-deployer",
    [string]$Region = "ap-southeast-3",
    [string]$ClusterName = "eks-runtime-containment-lab",
    [string]$NodegroupName = "lab-nodes",
    [ValidateSet(0, 1, 2)]
    [int]$DesiredSize = 0,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scalingConfig = "minSize=0,maxSize=2,desiredSize=$DesiredSize"
$argsUpdate = @(
    "eks", "update-nodegroup-config",
    "--profile", $AwsProfile,
    "--region", $Region,
    "--cluster-name", $ClusterName,
    "--nodegroup-name", $NodegroupName,
    "--scaling-config", $scalingConfig
)

Write-Host "EKS Runtime Containment Lab - Node Group Scaling"
Write-Host "Profile=$AwsProfile Region=$Region Cluster=$ClusterName Nodegroup=$NodegroupName DesiredSize=$DesiredSize DryRun=$DryRun"

if ($DryRun) {
    Write-Host "[DRY-RUN] aws $($argsUpdate -join ' ')"
    Write-Host "[DRY-RUN] aws eks describe-nodegroup --profile $AwsProfile --region $Region --cluster-name $ClusterName --nodegroup-name $NodegroupName --query nodegroup.scalingConfig"
    exit 0
}

& aws @argsUpdate
if ($LASTEXITCODE -ne 0) {
    throw "Failed to scale node group $NodegroupName (exit code $LASTEXITCODE)."
}

& aws eks describe-nodegroup `
    --profile $AwsProfile `
    --region $Region `
    --cluster-name $ClusterName `
    --nodegroup-name $NodegroupName `
    --query "nodegroup.scalingConfig"
if ($LASTEXITCODE -ne 0) {
    throw "Failed to describe node group $NodegroupName after scaling update (exit code $LASTEXITCODE)."
}

Write-Host "Node group scaling update requested."
