![EKS Runtime Containment. An isolated amber-lit shipping container held inside a steel containment gantry at twilight. CloudTrail digest verified.](docs/cover.png)

<p align="center">
  <strong>Post-exploit runtime containment for Amazon EKS across the Linux kernel, AWS IAM, and S3 VPC endpoints.</strong>
</p>

<p align="center">
  <a href="https://bintdev.gitbook.io/docs/eks-runtime-containment">GitBook notes</a> &nbsp; / &nbsp;
  <a href="docs/threat-model-irsa-vs-pod-identity.md">Threat model</a> &nbsp; / &nbsp;
  <a href="evidence/README.md">Evidence</a> &nbsp; / &nbsp;
  <a href="#verify-offline">Verify offline</a>
</p>

EKS Runtime Containment Lab isolates a compromised pod without taking down healthy replicas sharing the same IAM role. It combines Tetragon BPF LSM enforcement, per-pod EKS Pod Identity revocation through an out-of-cluster Lambda function, and an S3 Gateway Endpoint policy (`aws:SourceVpce`) that blocks off-VPC credential replay.

The live bundle in [`evidence/live-run-01/`](evidence/live-run-01/) comes from Amazon EKS 1.32 (`ap-southeast-3`, AL2023 nodes, Tetragon 1.8.0). It is scrubbed with HMAC-SHA256 and verified offline because the AWS Free Plan account locks on `2027-01-05`.

![In-cluster Tetragon enforcement, out-of-cluster Pod Identity IAM revocation, S3 Gateway Endpoint replay blocking, and CloudTrail audit trail](docs/architecture.png)

*Figure 1. Containment flow across Tetragon BPF LSM, the out-of-cluster Lambda revoker, IAM session tags, and the S3 Gateway Endpoint.*

## What it enforces

| Scenario | Test action | Verified live AWS result (`ap-southeast-3`) |
| --- | --- | --- |
| 1. Container escape | Open `/etc/shadow` from inside a pod running as `uid: 0` | Tetragon BPF LSM blocks the syscall and sends `SIGKILL` (exit code `137`). The watcher emits a Kubernetes Warning Event identifying a kernel kill, not an OOMKill. |
| 2. Credential pivot | Read the EKS Pod Identity token from `/bin/sh` and call S3 | The watcher deletes the pod and invokes the Lambda revoker. From Tetragon `t0` (`20:47:09.164Z`), `kms:Decrypt` returns HTTP `403` in `6,836 ms` and `s3:GetObject` returns HTTP `403` in `7,199 ms`. A healthy sibling pod on the same IAM role gets HTTP `200` `102 ms` after the compromised pod's S3 `403`. |
| 3. Off-VPC credential replay | Call S3 from outside the lab VPC using stolen STS keys | The S3 Gateway Endpoint bucket policy (`aws:SourceVpce`) returns HTTP `403` in `0 ms`. |
| 4. In-process RCE bypass | Read STS credentials inside Python without spawning a shell | Bypasses the shell-filtered Tetragon policy (known limit). Off-VPC S3 replay still fails with HTTP `403` in `0 ms`, and CloudTrail records the call. |

CloudTrail delivery lag across all 18 CloudTrail events in `correlated.jsonl` was `102.0 s` to `300.9 s` (`164.0 s` to `300.9 s` across the scenario entries in `expected-benchmarks.json`). Log file validation passed with `1/1 digest files valid` and `16/16 log files valid` ([`custody-receipt.json`](evidence/live-run-01/custody-receipt.json)).

## Components

- **Kernel policies (`k8s/tetragon/`):** Namespace-scoped `TracingPolicyNamespaced` rules. Tier 1 blocks escape syscalls with BPF LSM `Override` (`-EPERM`) and `SIGKILL`. Tier 2 alerts on shell or CLI reads matching `/eks-pod-identity-token`.
- **In-cluster watcher (`app/watcher/`):** Minimal Python pod with zero `iam:*` permissions. It emits Warning Events, deletes compromised pods on Tier 2 alerts, and invokes the revoker Lambda.
- **Lambda revoker (`lambda/revoker/`):** Non-VPC function that writes one inline Deny policy (`lab-runtime-pod-uid-deny`) on `lab-victim-*` roles scoped to `aws:PrincipalTag/kubernetes-pod-uid`, with a 10,240-character cap and circuit breaker.
- **Terraform (`terraform/`):** Split roots for `bootstrap-iam/`, `persistent/`, and ephemeral `eks/`. The deployer role denies changes to unrelated lab resources in the account (`cowrie-sensor-01`, `aliasseal`, `aliasseal-artifacts`, and `gateledger`).
- **Offline verification engine (`src/lab_engine/`):** Python 3.11+ standard-library correlator, HMAC-SHA256 scrubber, benchmark verifier, and CLI.

## Verify offline

No AWS credentials, Docker, or WSL2 required.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-evidence.ps1
```

That runs `pytest`, checks the synthetic test bundle, verifies [`evidence/live-run-01/`](evidence/live-run-01/), and runs the CLI walkthrough. To inspect only the walkthrough:

```powershell
$env:PYTHONPATH = "src"
python -m lab_engine --walkthrough --non-interactive
```

## Real vs Mocked

| Component | Live AWS (`ap-southeast-3`) | Windows offline replay |
| --- | --- | --- |
| Tetragon eBPF / BPF LSM | Kernel hooks on EKS AL2023 nodes | Replayed from scrubbed JSONL bundles |
| Kubernetes Warning Events | K8s API events emitted by watcher | Replayed from scrubbed JSONL records |
| CloudTrail management + S3 Data Events | Dedicated trail with log file validation | Verified offline via `validate-logs` receipt and SHA-256 |
| IAM inline Deny (`aws:PrincipalTag/kubernetes-pod-uid`) | Out-of-cluster Lambda revoker | Deterministic Python policy builder and circuit breaker |
| S3 Gateway Endpoint (`aws:SourceVpce`) | USD 0 Gateway Endpoint bucket policy | Recomputed from captured `AccessDenied` records |
| Synthetic test fixtures | Excluded from `evidence/` | Stored under `tests/fixtures/synthetic/` |

## Repository layout

- `app/victim/`, `app/watcher/`: demo workload and in-cluster watcher.
- `k8s/tetragon/`: Helm values and Tier 1 / Tier 2 `TracingPolicyNamespaced` manifests.
- `lambda/revoker/`: out-of-cluster IAM revoker.
- `terraform/`: `bootstrap-iam/`, `persistent/`, and `eks/` roots.
- `src/lab_engine/`: offline correlator, scrubber, benchmark engine, and CLI.
- `evidence/live-run-01/`: scrubbed live telemetry and custody receipt ([`evidence/README.md`](evidence/README.md)).
- `scripts/`: PowerShell helpers for experiments, scrubbing, offline verification, node scaling, and teardown.
- `docs/threat-model-irsa-vs-pod-identity.md`: why the lab uses EKS Pod Identity instead of IRSA.
- `.github/workflows/check.yml`: CI running `pytest` and offline verification on Python 3.12.
