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
| `cloudtrail_mgmt.json` | Scrubbed CloudTrail management events (`sts:AssumeRole`, `iam:PutRolePolicy`, `kms:Decrypt`, and related calls). |
| `cloudtrail_s3_data.json` | Scrubbed S3 Data Events for the bait bucket, including `aws:SourceVpce` denials. |
| `correlated.jsonl` | Minimal OCSF-aligned timeline keyed by `incident_id` and `kubernetes_pod_uid`. |
| `expected-benchmarks.json` | Reproducible timings (`T0`, `T1`, `T2`, `cloudtrail_lag_ms`, `iam_time_to_first_403_ms`, and sibling non-impact check). |

Raw captures and full `aws cloudtrail validate-logs` output stay in `raw-evidence/<run-id>/`, which is gitignored and never committed.

## Scrubbing and chain of custody

Live captures require a unique, non-default `$env:LAB_SCRUB_SALT`. The fail-closed scrubber (`src/lab_engine/scrubber.py`) pseudonymizes correlatable IDs (`kubernetes_pod_uid`, session IDs, VPC endpoint IDs) with HMAC-SHA256 and strips 12-digit AWS account IDs, `AKIA`/`ASIA` keys, `eyJ` JWTs, and public IPv4 addresses before writing any file.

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
