# Why EKS Pod Identity instead of IRSA

This lab uses EKS Pod Identity as its only pod identity setup and leaves out IRSA on purpose. When multiple replicas of a Deployment share one IAM role, the older IRSA revocation tricks either break healthy pods or fail to stop stolen tokens.

## Side-by-side comparison

| Property | IRSA with `aws:TokenIssueTime` | EKS Pod Identity with `aws:PrincipalTag/kubernetes-pod-uid` |
| --- | --- | --- |
| Live Terraform stack | Omitted (documented here only) | Sole stack (`eks-pod-identity-agent` in `terraform/eks/`) |
| Healthy sibling pods on revoke | Broken for up to about 55 minutes | Keep getting HTTP 200 |
| Off-cluster replay resistance | Stolen OIDC JWT can mint fresh STS tokens | Blocked immediately on S3 by the `aws:SourceVpce` bucket policy, revoked per pod UID |
| Downstream S3 and KMS scoping | `sts:RoleSessionName` does not evaluate on downstream APIs | `aws:PrincipalTag/kubernetes-pod-uid` evaluates on downstream APIs |
| IAM propagation race (5 to 60 s) | Exposed without an S3 bucket policy | Closed for S3 by the `aws:SourceVpce` bucket policy |

## 1. `aws:TokenIssueTime` breaks healthy sibling replicas

A common IAM revocation pattern attaches an inline Deny policy with `DateLessThan: {"aws:TokenIssueTime": "<timestamp>"}` to the workload role. If two or more pods share that role, revoking one pod knocks out every other pod too.

1. Every healthy sibling replica starts failing AWS API calls once IAM propagation finishes.
2. Standard AWS SDKs cache STS credentials in memory and do not force a refresh on HTTP 403 `AccessDenied`.
3. Healthy replicas stay broken until their cached token nears expiry, leaving traffic failing for up to 55 minutes.

## 2. IRSA allows OIDC JWT replay and breaks `sts:RoleSessionName`

With IRSA, kubelet mounts a signed OIDC JWT at `/var/run/secrets/eks.amazonaws.com/serviceaccount/token`. An attacker with code execution can read that file and copy it off the cluster.

Calling `sts:AssumeRoleWithWebIdentity` from outside the cluster with the stolen JWT mints a brand-new STS session with a newer `aws:TokenIssueTime`, bypassing the `DateLessThan` Deny policy. Conditioning a Deny on `sts:RoleSessionName` does not help either, because AWS only checks `sts:RoleSessionName` on `sts:AssumeRole*` calls, not on downstream `s3:GetObject` or `kms:Decrypt` requests.

## 3. How EKS Pod Identity plus `aws:SourceVpce` fixes this

EKS Pod Identity works in `ap-southeast-3` via `eks-auth.ap-southeast-3.api.aws`, so `terraform/eks/main.tf` sets `enable_irsa = false`.

EKS Pod Identity injects `kubernetes-pod-uid` and `kubernetes-pod-name` as transitive session tags on every assumed session. The out-of-cluster Lambda revoker (`lambda/revoker/handler.py`) writes one fixed inline Deny policy (`lab-runtime-pod-uid-deny`) on `lab-victim-*` roles matching `"StringEquals": {"aws:PrincipalTag/kubernetes-pod-uid": "<uid>"}`. AWS denies all current, refreshed, and role-chained sessions for that pod UID while sibling replicas keep getting HTTP 200.

The watcher pod itself has zero `iam:*` permissions. It only holds `lambda:InvokeFunction` for the revoker ARN plus pod delete and event create in `victim-app`, so a compromised pod does not give an attacker IAM write access. The Lambda keeps all denied UIDs in one inline policy, enforces a 10,240-character limit with a circuit breaker, and supports cleanup between test runs.

Because IAM updates take 5 to 60 seconds to propagate, the bait S3 bucket policy also enforces `aws:SourceVpce` (`enable_bait_source_vpce_policy=true`), denying `s3:GetObject` and `s3:ListBucket` for `lab-victim-*` principals unless the request arrives through the lab's USD 0 S3 Gateway Endpoint. Any off-VPC S3 replay is denied immediately with HTTP 403 as a preventive control.

## Known limit (Scenario 4)

EKS Pod Identity cannot stop in-process RCE inside the allowlisted Python runtime from reading cached STS credentials in memory or querying `http://169.254.170.23/v1/credentials` without spawning `/bin/sh`. That bypasses the shell-filtered Tetragon policy (`k8s/tetragon/tier2-credential-pivot.yaml`). When that happens, the `aws:SourceVpce` S3 bucket policy still blocks off-VPC S3 replay immediately, and CloudTrail management plus S3 Data Events record the attempt.
