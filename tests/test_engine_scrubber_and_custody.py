"""Tests for chain-of-custody receipts, pseudonymization, and fail-closed secret scrubbing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lab_engine.correlator import correlate_directory
from lab_engine.scrubber import (
    CustodyVerificationError,
    SecretLeakError,
    assert_no_secrets,
    pseudonymize_value,
    scrub_directory,
    scrub_payload,
    sha256_file,
    verify_cloudtrail_validation_receipt,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
NEG_DIR = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "negative_secrets"
RAW_SAMPLE_DIR = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "raw_sample"


@pytest.mark.parametrize(
    "leak_payload,expected_category",
    [
        ({"account": "123456789012"}, "aws_account_id"),
        ({"arn": "arn:aws:iam::123456789012:role/lab-victim-app"}, "aws_account_id_in_arn"),
        ({"key": "AKIA000000000000TEST"}, "aws_access_key_id"),
        ({"key": "ASIA000000000000TEST"}, "aws_access_key_id"),
        ({"principalId": "AROA000000000000TEST1"}, "iam_role_id"),
        (
            {
                "errorMessage": "See https://ap-southeast-3.console.aws.amazon.com/iam/home#/authorization-details/abc123def456ghi789jkl0123"
            },
            "auth_details_id",
        ),
        (
            {
                "errorMessage": "Call GetRequestAuthorizationDetails with authorization id: abc123def456ghi789jkl0123"
            },
            "auth_details_id",
        ),
        (
            {"token_text": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMtdGVzdCJ9.sig0"},
            "jwt_token",
        ),
        ({"secretAccessKey": "synthetic-secret-value"}, "secret_access_key_field"),
        ({"sessionToken": "synthetic-session-token"}, "session_token_field"),
        ({"ip": "18.141.22.10"}, "public_ipv4"),
        ({"ip": "52.95.110.1"}, "public_ipv4"),
        ({"ip": "8.8.8.8"}, "public_ipv4"),
    ],
)
def test_assert_no_secrets_fails_closed_on_every_leak_class(
    leak_payload: dict, expected_category: str
) -> None:
    with pytest.raises(SecretLeakError) as exc_info:
        assert_no_secrets(leak_payload)
    msg = str(exc_info.value)
    assert expected_category in msg
    # Must never echo raw secret values into exception text.
    for value in leak_payload.values():
        assert value not in msg


def test_private_rfc1918_and_pod_identity_link_local_preserved() -> None:
    safe_payload = {
        "pod_ip": "10.20.1.15",
        "vpc_cidr": "10.20.0.0",
        "metadata_endpoint": "169.254.170.23",
        "loopback": "127.0.0.1",
    }
    assert_no_secrets(safe_payload)


def test_scrub_payload_cleans_negative_leak_fixture() -> None:
    raw = json.loads((NEG_DIR / "raw_leak_sample.json").read_text(encoding="utf-8"))
    with pytest.raises(SecretLeakError):
        assert_no_secrets(raw)

    scrubbed = scrub_payload(raw, salt="unit-test-salt")
    assert_no_secrets(scrubbed)
    assert scrubbed["account_id"] == "REDACTED_ACCOUNT_ID"
    assert scrubbed["access_key_akia"] == "REDACTED_ACCESS_KEY"
    assert scrubbed["access_key_asia"] == "REDACTED_ACCESS_KEY"
    assert scrubbed["secretAccessKey"] == "REDACTED_SECRET_KEY"
    assert scrubbed["sessionToken"] == "REDACTED_SESSION_TOKEN"
    assert scrubbed["jwt"] == "REDACTED_JWT"
    assert scrubbed["source_ips_public"] == ["REDACTED_PUBLIC_IP"] * 3
    assert scrubbed["source_ips_private"] == ["10.20.1.15", "169.254.170.23"]


def test_hmac_pseudonymization_is_deterministic_and_salt_scoped() -> None:
    a1 = pseudonymize_value("a1b2c3d4-e5f6-4a7b-8c9d-1234567890ab", "salt-1", prefix="pod")
    a2 = pseudonymize_value("a1b2c3d4-e5f6-4a7b-8c9d-1234567890ab", "salt-1", prefix="pod")
    b1 = pseudonymize_value("a1b2c3d4-e5f6-4a7b-8c9d-1234567890ab", "salt-2", prefix="pod")
    assert a1 == a2
    assert a1 != b1
    assert a1.startswith("pod-")


def test_verify_cloudtrail_validation_receipt() -> None:
    valid_text = (NEG_DIR / "valid_cloudtrail_validation.txt").read_text(encoding="utf-8")
    parsed = verify_cloudtrail_validation_receipt(valid_text)
    assert parsed["valid"] is True
    assert parsed["digest_files_valid"] == 12
    assert parsed["log_files_valid"] == 4

    invalid_text = (NEG_DIR / "invalid_cloudtrail_validation.txt").read_text(encoding="utf-8")
    with pytest.raises(CustodyVerificationError):
        verify_cloudtrail_validation_receipt(invalid_text)

    with pytest.raises(CustodyVerificationError):
        verify_cloudtrail_validation_receipt("")

    with pytest.raises(CustodyVerificationError):
        verify_cloudtrail_validation_receipt("0/0 digest files valid\n0/0 log files valid\n")


def test_scrub_directory_emits_custody_receipt_and_preserves_joins(tmp_path: Path) -> None:
    out_dir = tmp_path / "scrubbed"
    receipt_file = NEG_DIR / "valid_cloudtrail_validation.txt"
    receipt = scrub_directory(
        RAW_SAMPLE_DIR,
        out_dir,
        salt="custody-test-salt",
        cloudtrail_receipt_path=receipt_file,
    )
    assert receipt["scrub_verified"] is True
    assert receipt["cloudtrail_validation"]["valid"] is True
    assert "tetragon.jsonl" in receipt["pre_scrub_sha256"]
    assert "cloudtrail_s3_data.json" in receipt["pre_scrub_sha256"]
    assert receipt["pre_scrub_sha256"]["tetragon.jsonl"] == sha256_file(RAW_SAMPLE_DIR / "tetragon.jsonl")
    assert receipt["post_scrub_sha256"]["tetragon.jsonl"] == sha256_file(out_dir / "tetragon.jsonl")
    assert (out_dir / "custody-receipt.json").is_file()

    # Cross-layer join still links Tetragon and CloudTrail S3 Data Event on pseudonymized pod UID.
    correlated = correlate_directory(out_dir)
    assert len(correlated) == 2
    assert_no_secrets(correlated)
    pod_uids = {e["kubernetes_pod_uid"] for e in correlated}
    assert len(pod_uids) == 1
    assert next(iter(pod_uids)).startswith("pod-")
    assert len({e["incident_id"] for e in correlated}) == 1


def test_uuid_prefixes_role_id_and_auth_details_redaction() -> None:
    pod_uuid = "11111111-2222-3333-4444-555555555555"
    evt_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    req_uuid = "99999999-8888-7777-6666-555555555555"
    kms_uuid = "12345678-1234-1234-1234-1234567890ab"
    meta_uuid = "abcdefab-1234-5678-90ab-abcdefabcdef"
    raw = {
        "eventID": evt_uuid,
        "sharedEventID": evt_uuid,
        "requestID": req_uuid,
        "kubernetes_pod_uid": pod_uuid,
        "requestParameters": {
            "roleSessionName": f"eks-eks-runtim-victim-app-{pod_uuid}",
            "tags": [{"key": "kubernetes-pod-uid", "value": pod_uuid}],
        },
        "responseElements": {
            "assumedRoleUser": {
                "arn": f"arn:aws:sts::123456789012:assumed-role/lab-victim-app/eks-eks-runtim-victim-app-{pod_uuid}",
                "assumedRoleId": f"AROA000000000000TEST1:eks-eks-runtim-victim-app-{pod_uuid}",
            }
        },
        "userIdentity": {
            "principalId": f"AROA000000000000TEST1:eks-eks-runtim-victim-app-{pod_uuid}",
            "sessionContext": {"sessionIssuer": {"principalId": "AROA000000000000TEST1"}},
        },
        "errorMessage": (
            f"denied on arn:aws:kms:ap-southeast-3:123456789012:key/{kms_uuid}. "
            "Go to https://ap-southeast-3.console.aws.amazon.com/iam/home?region=ap-southeast-3#"
            "/authorization-details/abc123def456ghi789jkl0123 "
            "or call GetRequestAuthorizationDetails with authorization id: abc123def456ghi789jkl0123"
        ),
        "involvedObject": {"uid": pod_uuid},
        "metadata": {"uid": meta_uuid},
        "pod": {"uid": pod_uuid},
        "message": f"Parallel pod deletion for pod_uid={pod_uuid}.",
    }

    scrubbed = scrub_payload(raw, salt="prefix-test-salt")
    assert_no_secrets(scrubbed)
    assert scrubbed["eventID"].startswith("evt-")
    assert scrubbed["sharedEventID"] == scrubbed["eventID"]
    assert scrubbed["requestID"].startswith("req-")
    assert scrubbed["kubernetes_pod_uid"].startswith("pod-")
    assert scrubbed["requestParameters"]["tags"][0]["value"] == scrubbed["kubernetes_pod_uid"]
    assert scrubbed["involvedObject"]["uid"] == scrubbed["kubernetes_pod_uid"]
    assert scrubbed["pod"]["uid"] == scrubbed["kubernetes_pod_uid"]
    assert f"pod_uid={scrubbed['kubernetes_pod_uid']}" in scrubbed["message"]
    assert scrubbed["metadata"]["uid"].startswith("id-")
    assert ":key/kms-" in scrubbed["errorMessage"]
    assert "authorization-details/REDACTED_AUTH_DETAILS_ID" in scrubbed["errorMessage"]
    assert "authorization id: REDACTED_AUTH_DETAILS_ID" in scrubbed["errorMessage"]
    assert "AROA" not in json.dumps(scrubbed)
    assert "abc123def456ghi789jkl0123" not in json.dumps(scrubbed)

    sess_name = scrubbed["requestParameters"]["roleSessionName"]
    assert sess_name.startswith("sess-")
    assert scrubbed["responseElements"]["assumedRoleUser"]["arn"].endswith(f"/{sess_name}")
    role_id = scrubbed["userIdentity"]["sessionContext"]["sessionIssuer"]["principalId"]
    assert role_id.startswith("roleid-")
    assert scrubbed["userIdentity"]["principalId"] == f"{role_id}:{sess_name}"
    assert scrubbed["responseElements"]["assumedRoleUser"]["assumedRoleId"] == f"{role_id}:{sess_name}"
