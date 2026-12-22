# EKS Runtime Containment Lab

This lab tests what happens after an attacker already has code execution inside an Amazon EKS container. It stops container escapes in the Linux kernel, revokes AWS permissions for only the compromised pod, and blocks stolen credentials from working outside the VPC.

I ran the full setup live on Amazon EKS 1.32 (AL2023 nodes, Tetragon 1.8.0) in AWS Jakarta (`ap-southeast-3`), captured the real kernel, Kubernetes, and CloudTrail telemetry, scrubbed out sensitive IDs, and tore the cluster down right away so my AWS Free Plan credits would not vanish overnight. Because that AWS Free Plan account locks on `2027-01-05`, I saved the live results as a hash-verified offline bundle that anyone can replay on Windows with plain Python.

For the full technical walkthrough, build snags, and runbook, read the [GitBook notes](https://bintdev.gitbook.io/docs/eks-runtime-containment).

## What the live AWS run proved

I tested four post-exploit scenarios against a two-replica demo web app (`victim-app`) sharing one IAM role in `ap-southeast-3`:

| Scenario | What I tried | Live AWS result |
| --- | --- | --- |
| 1. Container escape | Opened `/etc/shadow` from inside a compromised pod | Tetragon BPF LSM blocked the call and killed the process with exit code `137`. The watcher logged a Kubernetes Warning Event explaining it was a kernel kill, not an OOMKill. |
| 2. Credential pivot | Spawned a shell to read the EKS Pod Identity token and call S3 | The watcher deleted the pod and called an out-of-cluster Lambda revoker. The compromised pod hit its first HTTP `403` after `7,199 ms`, while the healthy sibling replica kept getting HTTP `200` `102 ms` later. |
| 3. Off-VPC credential replay | Copied temporary STS keys off the cluster and called S3 from outside the VPC | The S3 Gateway Endpoint bucket policy (`aws:SourceVpce`) blocked the replay in `0 ms` with HTTP `403`, before IAM revocation finished propagating. |
| 4. In-process RCE bypass | Read credentials directly inside Python without spawning a shell | Evaded the shell-filtered Tetragon hook as expected. `aws:SourceVpce` still blocked off-VPC S3 replay at `0 ms`, and CloudTrail logged the attempt. |

Real CloudTrail delivery took `172.3 s` to `300.9 s` in this run, which is way too slow to stop an active container compromise on its own. CloudTrail log validation passed with `1/1 digest files valid` and `16/16 log files valid`, recorded in [evidence/live-run-01/custody-receipt.json](evidence/live-run-01/custody-receipt.json).

## Try the offline demo (one command)

You do not need AWS credentials, Docker, or WSL2. The offline verification engine (`src/lab_engine/`) uses Python 3.11+ standard library only.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-evidence.ps1
```

That runs the pytest suite, checks the synthetic test bundle, replays the scrubbed Jakarta live run (`evidence/live-run-01/`), and prints the walkthrough summary. If you only want the walkthrough:

```powershell
$env:PYTHONPATH = "src"
python -m lab_engine --walkthrough --non-interactive
```

## How the pieces fit together

A namespace-scoped Tetragon policy (`k8s/tetragon/tier1-container-escape.yaml`) uses BPF LSM hooks to kill container escape attempts synchronously. When a shell or CLI tool reads the projected Pod Identity token instead (`k8s/tetragon/tier2-credential-pivot.yaml`), a small in-cluster watcher (`app/watcher/watcher.py`, zero `iam:*` permissions) deletes the pod and invokes an out-of-cluster Lambda revoker (`lambda/revoker/handler.py`).

That Lambda writes one inline Deny policy scoped to `aws:PrincipalTag/kubernetes-pod-uid`, so healthy sibling pods keep working. See [docs/threat-model-irsa-vs-pod-identity.md](docs/threat-model-irsa-vs-pod-identity.md) for why I skipped IRSA and `aws:TokenIssueTime`. While IAM updates propagate (usually 5 to 60 seconds), a free S3 Gateway VPC Endpoint with `aws:SourceVpce` blocks external S3 replays at `0 ms`.

All Terraform runs under a dedicated non-root deployer role (`terraform/bootstrap-iam/`) with explicit Deny rules protecting my other lab resources in the same account (`cowrie-sensor-01`, `aliasseal`, `aliasseal-artifacts`, and `gateledger`).

A few real bugs bit me while testing in Jakarta: my AWS Free Plan rejected `t3.medium` nodes so I had to switch to `c7i-flex.large`, Tetragon saw kubelet's resolved symlink path instead of the mount path until I switched to `Postfix` matching, and IAM handed URL-encoded policy documents back to the Lambda revoker. The full story is in the [GitBook build notes](https://bintdev.gitbook.io/docs/eks-runtime-containment/build-notes).

## Real vs Mocked contract

| Component | Live AWS (`ap-southeast-3`) | Windows offline replay |
| --- | --- | --- |
| Tetragon eBPF / BPF LSM | Real kernel hooks on EKS AL2023 nodes | Replayed from scrubbed JSONL bundles |
| Kubernetes Warning Events | Real K8s API events emitted by watcher | Replayed from scrubbed JSONL records |
| CloudTrail management + S3 Data Events | Dedicated trail with log file validation | Verified offline via `validate-logs` receipt and SHA-256 |
| IAM inline Deny (`aws:PrincipalTag/kubernetes-pod-uid`) | Real out-of-cluster Lambda revoker | Deterministic Python policy builder and circuit breaker |
| S3 Gateway Endpoint (`aws:SourceVpce`) | Real USD 0 Gateway Endpoint bucket policy | Recomputed from captured `AccessDenied` records |
| Synthetic test fixtures | Never placed in `evidence/` | Kept under `tests/fixtures/synthetic/` |

## Repository layout

- `app/victim/` and `app/watcher/`: demo workload and in-cluster watcher pod.
- `k8s/tetragon/`: Tetragon Helm values and Tier 1 / Tier 2 `TracingPolicyNamespaced` policies.
- `lambda/revoker/`: out-of-cluster Lambda IAM revoker with circuit breaker and 10,240-char policy cap.
- `terraform/`: split roots for `bootstrap-iam/`, `persistent/`, and ephemeral `eks/`.
- `src/lab_engine/`: pure-Python offline correlator, scrubber, benchmark engine, and CLI.
- `evidence/live-run-01/`: scrubbed live AWS telemetry and custody receipt (see [evidence/README.md](evidence/README.md)).
- `scripts/`: PowerShell helpers for running scenarios, capturing and scrubbing evidence, scaling nodes to zero, and gated teardown.
