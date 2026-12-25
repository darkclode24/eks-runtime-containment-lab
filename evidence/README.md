# Live evidence directory

`evidence/live-run-01/` holds the scrubbed, correlated, and verified telemetry from my live `ap-southeast-3` AWS run (`"data_origin": "live_aws"`).

## Separation from synthetic fixtures

Only scrubbed live AWS bundles belong in `evidence/`, and every bundle must carry `"data_origin": "live_aws"` in its `custody-receipt.json`. Synthetic unit test fixtures live under `tests/fixtures/synthetic/` with `"data_origin": "synthetic"`. Never copy synthetic files into `evidence/`.

## Files in each bundle

Running `scripts/capture-and-scrub.ps1` creates one folder per run at `evidence/<run-id>/`:

| File | Contents |
| --- | --- |
| `custody-receipt.json` | `schema_version`, `data_origin` (`live_aws`), `pseudonym_scheme` (`hmac-sha256`), pre-scrub and post-scrub SHA-256 hashes, CloudTrail validation summary, and `scrub_verified: true`. |
| `tetragon.jsonl` | Scrubbed Tetragon kernel events from EKS AL2023 nodes. |
| `k8s_events.jsonl` | Scrubbed Kubernetes Warning Events with `incident_id` and Tier 1 exit code `137` notes. |
| `cloudtrail_mgmt.json` | Scrubbed CloudTrail management events: 4 `sts:AssumeRole` calls and 1 `kms:Decrypt` `AccessDenied` call. |
| `cloudtrail_s3_data.json` | Scrubbed S3 Data Events for the bait bucket, including `aws:SourceVpce` denials. |
| `correlated.jsonl` | Minimal OCSF-aligned timeline keyed by `incident_id` and `kubernetes_pod_uid`. |
| `expected-benchmarks.json` | Reproducible timings (`T0`, `T1`, `T2`, `cloudtrail_lag_ms`, `iam_time_to_first_403_ms`, and sibling non-impact check). |

Raw captures and full `aws cloudtrail validate-logs` output stay in `raw-evidence/<run-id>/`, which is gitignored and never committed.

## Notes on `live-run-01`

- **CloudTrail management coverage.** `cloudtrail_mgmt.json` contains 4 `sts:AssumeRole` events and 1 `kms:Decrypt` `AccessDenied` event. It does not contain an `iam:PutRolePolicy` event from the Lambda revoker, so `expected-benchmarks.json` records `iam_revocation_time: null` and `iam_time_to_first_403_ms: null` for `tier2_credential_pivot`.
- **Tier 2 timings.** Tetragon logged `t0` at `2026-12-22T20:47:09.164Z`. The first S3 `GetObject` call (`t1` at `2026-12-22T20:47:09.120Z`) arrived `44 ms` before `t0`. The compromised pod hit `kms:Decrypt` HTTP `403` at `2026-12-22T20:47:16.000Z` (`6,836 ms` after `t0`) and `s3:GetObject` HTTP `403` at `2026-12-22T20:47:16.363Z` (`7,199 ms` after `t0`). The healthy sibling pod (`victim-app-55d9d77d48-tdh4n`) got `s3:GetObject` HTTP `200` at `2026-12-22T20:47:16.465Z` (`102 ms` after the compromised pod's S3 `403`, and `465 ms` after `kms:Decrypt` `403`).
- **CloudTrail delivery lag.** Across all 18 CloudTrail events in `correlated.jsonl`, delivery lag ranged from `102.0 s` (`sts:AssumeRole` at `20:48:10.000Z` visible at `20:49:52.000Z`) to `300.9 s` (`s3:GetObject` at `20:47:09.120Z` visible at `20:52:10.000Z`). Across the 5 scenario entries with lag values in `expected-benchmarks.json`, the range is `164.0 s` to `300.9 s`.
- **Null `incident_id` in `expected-benchmarks.json`.** `compute_bundle_benchmarks` computes metrics per `scenario` rather than per `incident_id`, so `incident_id` is `null` in every scenario object. In `correlated.jsonl`, Kubernetes Warning Events carry the watcher's `lab.eks/incident-id` annotation, while Tetragon events generate an `incident_id` hash from pod UID, policy name, and detection timestamp.
- **Repeated Warning Events on `gxz72`.** `k8s_events.jsonl` holds 4 repeated pairs of Tier 1 and Tier 2 Warning Events for `victim-app-55d9d77d48-gxz72` at `20:44:40`, `20:44:56`, `20:45:19`, and `20:45:53` UTC. Those came from watcher backoff replay after the earlier detection on that pod.
- **Lab pod user.** The vulnerable `victim-app` container runs as `uid: 0` in this run.
- **Offline verification.** The AWS Free Plan account used for this capture locks on `2027-01-05`, so the bundle is preserved here for offline verification.

## Scrubbing and chain of custody

Live captures require a unique, non-default `$env:LAB_SCRUB_SALT`. The fail-closed scrubber (`src/lab_engine/scrubber.py`) pseudonymizes correlatable IDs with HMAC-SHA256 using field-specific prefixes (`pod-` for pod UIDs, `evt-` for CloudTrail event IDs, `req-` for request IDs, `kms-` for KMS key ARNs, `id-` for other UUIDs, `roleid-` for `AROA` IAM role IDs, `sess-` for session names, `acct-` for account IDs in ARNs, and `vpce-` for VPC endpoint IDs). It replaces standalone 12-digit AWS account IDs, `AKIA`/`ASIA` keys, `eyJ` JWTs, public IPv4 addresses, and IAM `authorization-details` IDs (`REDACTED_AUTH_DETAILS_ID`) before writing any file.

## Verify offline

No AWS credentials, Docker, or WSL2 needed:

```powershell
# Run pytest, synthetic bundle checks, and all live bundles in evidence/
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify-evidence.ps1

# Verify one live bundle directly
python -m lab_engine verify evidence/live-run-01

# Recompute and compare benchmarks
python -m lab_engine benchmark evidence/live-run-01 --verify evidence/live-run-01/expected-benchmarks.json
```
