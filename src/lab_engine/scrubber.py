"""Chain-of-custody receipts, HMAC pseudonymization, and fail-closed secret scrubber."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from .schema import SCHEMA_VERSION, read_jsonl, write_jsonl

REDACTED_ACCOUNT = "REDACTED_ACCOUNT_ID"
REDACTED_ACCESS_KEY = "REDACTED_ACCESS_KEY"
REDACTED_SECRET_KEY = "REDACTED_SECRET_KEY"
REDACTED_SESSION_TOKEN = "REDACTED_SESSION_TOKEN"
REDACTED_JWT = "REDACTED_JWT"
REDACTED_PUBLIC_IP = "REDACTED_PUBLIC_IP"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
INCIDENT_ID_RE = re.compile(r"\binc-[0-9a-f]{12}\b")
ARN_RE = re.compile(
    r"(arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:)(\d{12}|acct-[0-9a-f]{12}|REDACTED_ACCOUNT_ID)(:[^\s\"',;}\]]+)?"
)
ARN_NUMERIC_ACCOUNT_RE = re.compile(r"arn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:\d{12}:")
STANDALONE_12_DIGIT_RE = re.compile(r"(?<![A-Za-z0-9])(\d{12})(?![A-Za-z0-9])")
ACCESS_KEY_RE = re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+)?\b")
IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
VPCE_ID_RE = re.compile(r"\bvpce-[0-9a-f]{8,17}\b")

SECRET_KEY_NAMES_ACCESS = frozenset(
    {"secretaccesskey", "secret_access_key", "aws_secret_access_key"}
)
SECRET_KEY_NAMES_TOKEN = frozenset(
    {"sessiontoken", "session_token", "aws_session_token", "id_token", "access_token", "jwt"}
)
POD_UID_KEYS = frozenset({"kubernetes_pod_uid", "kubernetes-pod-uid", "pod_uid"})
SESSION_ID_KEYS = frozenset({"principalId", "principal_id", "roleSessionName", "role_session_name", "session_id"})

ALLOWED_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.170.23/32"),
    ipaddress.ip_network("0.0.0.0/32"),
)


class SecretLeakError(RuntimeError):
    """Raised when fail-closed secret verification detects unredacted sensitive data."""


class CustodyVerificationError(ValueError):
    """Raised when CloudTrail validation receipts or custody hashes fail verification."""


def sha256_file(path: Path | str) -> str:
    """Compute the lowercase hex SHA-256 digest of a file."""
    target = Path(path)
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pseudonymize_value(value: str, salt: str, *, prefix: str = "id") -> str:
    """Return a deterministic HMAC-SHA256 pseudonym preserving joinability."""
    if not isinstance(salt, str) or not salt:
        raise ValueError("salt must be a non-empty string.")
    mac = hmac.new(salt.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}-{mac[:12]}"


def is_allowed_non_public_ipv4(ip_str: str) -> bool:
    """Return True if `ip_str` is an RFC1918 lab IP, loopback, or Pod Identity link-local."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True
    return any(addr in network for network in ALLOWED_PRIVATE_NETWORKS)


def _strip_allowed_numeric_spans(text: str) -> str:
    """Mask UUID and incident ID spans so trailing 12-digit segments do not trigger account ID checks."""
    masked = UUID_RE.sub("UUID_MASKED", text)
    masked = INCIDENT_ID_RE.sub("INC_MASKED", masked)
    return masked


def _scrub_arn(match: re.Match[str], salt: str) -> str:
    prefix = match.group(1)
    account = match.group(2)
    suffix = match.group(3) or ""
    if account.isdigit() and len(account) == 12:
        acct_pseudo = pseudonymize_value(account, salt, prefix="acct")
    else:
        acct_pseudo = account
    # Preserve `lab-victim-*` prefix while pseudonymizing session or arbitrary suffixes.
    if suffix.startswith(":assumed-role/"):
        parts = suffix.split("/")
        if len(parts) >= 3:
            role_name = parts[1]
            sess_name = "/".join(parts[2:])
            sess_pseudo = pseudonymize_value(sess_name, salt, prefix="sess")
            suffix = f":assumed-role/{role_name}/{sess_pseudo}"
    return f"{prefix}{acct_pseudo}{suffix}"


def _scrub_string(value: str, salt: str, *, key_name: str | None = None) -> str:
    if not value:
        return value

    lower_key = (key_name or "").lower()
    if lower_key in SECRET_KEY_NAMES_ACCESS and not value.startswith("REDACTED_"):
        return REDACTED_SECRET_KEY
    if lower_key == "jwt" and not value.startswith("REDACTED_"):
        return REDACTED_JWT
    if lower_key in SECRET_KEY_NAMES_TOKEN and not value.startswith("REDACTED_"):
        if JWT_RE.search(value):
            return JWT_RE.sub(REDACTED_JWT, value)
        return REDACTED_SESSION_TOKEN

    text = value
    # 1. Strip JWTs first.
    text = JWT_RE.sub(REDACTED_JWT, text)
    # 2. Strip AKIA/ASIA access keys.
    text = ACCESS_KEY_RE.sub(REDACTED_ACCESS_KEY, text)
    # 3. Pseudonymize ARNs (account ID + assumed-role session suffix).
    text = ARN_RE.sub(lambda m: _scrub_arn(m, salt), text)
    # 4. Pseudonymize UUIDs (pod UIDs, etc.) deterministically before standalone 12-digit scan.
    if lower_key in POD_UID_KEYS or UUID_RE.search(text):
        text = UUID_RE.sub(lambda m: pseudonymize_value(m.group(0).lower(), salt, prefix="pod"), text)
    # 5. Pseudonymize VPC endpoint IDs consistently so joins still work.
    text = VPCE_ID_RE.sub(lambda m: pseudonymize_value(m.group(0), salt, prefix="vpce"), text)
    # 6. Pseudonymize session identifiers for known keys.
    if lower_key in SESSION_ID_KEYS and not text.startswith(("sess-", "REDACTED_")):
        if ":" in text:
            left, right = text.split(":", 1)
            text = f"{left}:{pseudonymize_value(right, salt, prefix='sess')}"
        else:
            text = pseudonymize_value(text, salt, prefix="sess")
    # 7. Strip standalone 12-digit AWS account IDs.
    def _replace_acct(match: re.Match[str]) -> str:
        start = match.start()
        if start >= 4 and text[start - 4 : start] in {"inc-", "pod-"}:
            return match.group(0)
        if start >= 5 and text[start - 5 : start] in {"acct-", "sess-", "vpce-"}:
            return match.group(0)
        return REDACTED_ACCOUNT

    text = STANDALONE_12_DIGIT_RE.sub(_replace_acct, text)
    # 8. Strip all non-private public IPv4 addresses while preserving RFC1918 lab CIDRs.
    def _replace_ip(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        if is_allowed_non_public_ipv4(candidate):
            return candidate
        return REDACTED_PUBLIC_IP

    text = IPV4_RE.sub(_replace_ip, text)
    return text


def scrub_payload(payload: Any, *, salt: str, _key_name: str | None = None) -> Any:
    """Recursively pseudonymize correlatable IDs and hard-strip sensitive values."""
    if isinstance(payload, str):
        return _scrub_string(payload, salt, key_name=_key_name)
    if isinstance(payload, Mapping):
        out: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            if key_str in POD_UID_KEYS and isinstance(v, str) and v.strip():
                if v.startswith("pod-"):
                    out[key_str] = v
                else:
                    out[key_str] = pseudonymize_value(v.strip().lower(), salt, prefix="pod")
            else:
                out[key_str] = scrub_payload(v, salt=salt, _key_name=key_str)
        return out
    if isinstance(payload, list):
        return [scrub_payload(item, salt=salt, _key_name=_key_name) for item in payload]
    if isinstance(payload, tuple):
        return [scrub_payload(item, salt=salt, _key_name=_key_name) for item in payload]
    return payload


def _scan_for_leaks(payload: Any, findings: dict[str, int], *, key_name: str | None = None) -> None:
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            _scan_for_leaks(v, findings, key_name=str(k))
        return
    if isinstance(payload, (list, tuple)):
        for item in payload:
            _scan_for_leaks(item, findings, key_name=key_name)
        return
    if not isinstance(payload, str) or not payload:
        return

    lower_key = (key_name or "").lower()
    if lower_key in SECRET_KEY_NAMES_ACCESS and not payload.startswith("REDACTED_"):
        findings["secret_access_key_field"] = findings.get("secret_access_key_field", 0) + 1
    if lower_key in SECRET_KEY_NAMES_TOKEN and not payload.startswith("REDACTED_"):
        findings["session_token_field"] = findings.get("session_token_field", 0) + 1

    if ARN_NUMERIC_ACCOUNT_RE.search(payload):
        findings["aws_account_id_in_arn"] = findings.get("aws_account_id_in_arn", 0) + len(
            ARN_NUMERIC_ACCOUNT_RE.findall(payload)
        )
    if ACCESS_KEY_RE.search(payload):
        findings["aws_access_key_id"] = findings.get("aws_access_key_id", 0) + len(
            ACCESS_KEY_RE.findall(payload)
        )
    if JWT_RE.search(payload):
        findings["jwt_token"] = findings.get("jwt_token", 0) + len(JWT_RE.findall(payload))

    masked = _strip_allowed_numeric_spans(payload)
    # Remove already-pseudonymized prefixes before checking standalone 12 digits.
    masked = re.sub(r"\b(?:pod|acct|sess|vpce)-[0-9a-f]{12}\b", "PSEUDO_MASKED", masked)
    masked = ARN_RE.sub("ARN_MASKED", masked)
    acct_hits = STANDALONE_12_DIGIT_RE.findall(masked)
    if acct_hits:
        findings["aws_account_id"] = findings.get("aws_account_id", 0) + len(acct_hits)

    for ip_match in IPV4_RE.findall(payload):
        try:
            ipaddress.IPv4Address(ip_match)
        except ValueError:
            continue
        if not is_allowed_non_public_ipv4(ip_match):
            findings["public_ipv4"] = findings.get("public_ipv4", 0) + 1


def assert_no_secrets(payload: Any) -> None:
    """Fail closed with SecretLeakError if any secret, account ID, JWT, or public IP remains."""
    findings: dict[str, int] = {}
    _scan_for_leaks(payload, findings)
    if findings:
        summary = ", ".join(f"{k}={v}" for k, v in sorted(findings.items()))
        raise SecretLeakError(f"Fail-closed secret scan detected unredacted values: {summary}")


def verify_cloudtrail_validation_receipt(text: str) -> dict[str, Any]:
    """Parse `aws cloudtrail validate-logs` output and reject invalid or missing logs."""
    if not isinstance(text, str) or not text.strip():
        raise CustodyVerificationError("CloudTrail validation receipt is empty.")

    digest_match = re.search(r"(\d+)\s*/\s*(\d+)\s+digest files valid", text, re.IGNORECASE)
    log_match = re.search(r"(\d+)\s*/\s*(\d+)\s+log files valid", text, re.IGNORECASE)
    invalid_matches = re.findall(r"(\d+)\s+(?:digest|log)\s+files?\s+(?:invalid|modified|corrupt)", text, re.IGNORECASE)
    missing_matches = re.findall(r"(\d+)\s+(?:digest|log)\s+files?\s+missing", text, re.IGNORECASE)
    inline_invalid = re.search(r"\b(INVALID|MODIFIED|FAILED|ERROR)\b", text)

    errors: list[str] = []
    if not digest_match:
        errors.append("Missing digest files validity summary.")
    if not log_match:
        errors.append("Missing log files validity summary.")

    digest_valid = int(digest_match.group(1)) if digest_match else 0
    digest_total = int(digest_match.group(2)) if digest_match else 0
    log_valid = int(log_match.group(1)) if log_match else 0
    log_total = int(log_match.group(2)) if log_match else 0
    invalid_count = sum(int(x) for x in invalid_matches)
    missing_count = sum(int(x) for x in missing_matches)

    if digest_total <= 0 or digest_valid != digest_total:
        errors.append(f"Digest validation failed ({digest_valid}/{digest_total} valid).")
    if log_total <= 0 or log_valid != log_total:
        errors.append(f"Log validation failed ({log_valid}/{log_total} valid).")
    if invalid_count > 0:
        errors.append(f"Found {invalid_count} invalid or modified CloudTrail files.")
    if missing_count > 0:
        errors.append(f"Found {missing_count} missing CloudTrail files.")
    if inline_invalid and invalid_count == 0 and missing_count == 0:
        errors.append(f"Receipt contains failure marker: {inline_invalid.group(1)}.")

    result = {
        "valid": len(errors) == 0,
        "digest_files_valid": digest_valid,
        "digest_files_total": digest_total,
        "log_files_valid": log_valid,
        "log_files_total": log_total,
        "invalid_count": invalid_count,
        "missing_count": missing_count,
        "errors": errors,
    }
    if not result["valid"]:
        raise CustodyVerificationError("; ".join(errors))
    return result


def scrub_directory(
    input_dir: Path | str,
    output_dir: Path | str,
    *,
    salt: str,
    cloudtrail_receipt_path: Path | str | None = None,
) -> dict[str, Any]:
    """Scrub a raw evidence directory, verify zero leaks, and emit custody-receipt.json."""
    src = Path(input_dir)
    dst = Path(output_dir)
    if not src.is_dir():
        raise FileNotFoundError(f"Input directory not found: {src}")

    pre_hashes: dict[str, str] = {}
    post_hashes: dict[str, str] = {}
    staged_outputs: list[tuple[Path, str, Any]] = []
    origins_seen: set[str] = set()

    for path in sorted(src.iterdir()):
        if not path.is_file():
            continue
        if path.name == "custody-receipt.json":
            continue
        rel = path.name
        pre_hashes[rel] = sha256_file(path)

        if path.suffix == ".jsonl":
            records = read_jsonl(path, validate=False)
            for rec in records:
                meta = rec.get("metadata")
                origin = rec.get("data_origin") or (meta.get("data_origin") if isinstance(meta, Mapping) else None)
                if isinstance(origin, str):
                    origins_seen.add(origin)
            scrubbed = [scrub_payload(rec, salt=salt) for rec in records]
            assert_no_secrets(scrubbed)
            staged_outputs.append((dst / rel, "jsonl", scrubbed))
        elif path.suffix == ".json":
            with path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, Mapping) and isinstance(data.get("data_origin"), str):
                origins_seen.add(data["data_origin"])
            elif isinstance(data, Mapping) and isinstance(data.get("Records"), list):
                for rec in data["Records"]:
                    if isinstance(rec, Mapping) and isinstance(rec.get("data_origin"), str):
                        origins_seen.add(rec["data_origin"])
            scrubbed = scrub_payload(data, salt=salt)
            assert_no_secrets(scrubbed)
            staged_outputs.append((dst / rel, "json", scrubbed))

    receipt_file = Path(cloudtrail_receipt_path) if cloudtrail_receipt_path else (src / "cloudtrail-validation.txt")
    if receipt_file.is_file():
        pre_hashes[receipt_file.name] = sha256_file(receipt_file)
        ct_validation = verify_cloudtrail_validation_receipt(receipt_file.read_text(encoding="utf-8"))
    else:
        ct_validation = {
            "valid": None,
            "status": "not_provided",
            "digest_files_valid": 0,
            "digest_files_total": 0,
            "log_files_valid": 0,
            "log_files_total": 0,
            "invalid_count": 0,
            "missing_count": 0,
            "errors": [],
        }

    # Only create output files after every staged payload passes assert_no_secrets.
    dst.mkdir(parents=True, exist_ok=True)
    for out_path, kind, content in staged_outputs:
        if kind == "jsonl":
            write_jsonl(out_path, content, validate=False, sort_keys=True)
        else:
            with out_path.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(content, handle, sort_keys=True, indent=2, ensure_ascii=True)
                handle.write("\n")
        post_hashes[out_path.name] = sha256_file(out_path)

    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "data_origin": next(iter(origins_seen)) if len(origins_seen) == 1 else "unknown",
        "pseudonym_scheme": "hmac-sha256",
        "pre_scrub_sha256": pre_hashes,
        "post_scrub_sha256": post_hashes,
        "cloudtrail_validation": ct_validation,
        "scrub_verified": True,
    }
    assert_no_secrets(receipt)
    receipt_out = dst / "custody-receipt.json"
    with receipt_out.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(receipt, handle, sort_keys=True, indent=2, ensure_ascii=True)
        handle.write("\n")
    return receipt
