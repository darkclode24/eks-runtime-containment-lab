"""Automated IaC compliance audit tests for all three Terraform roots."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[1]
TF_ROOT = REPO_ROOT / "terraform"
BOOTSTRAP_DIR = TF_ROOT / "bootstrap-iam"
PERSISTENT_DIR = TF_ROOT / "persistent"
EKS_DIR = TF_ROOT / "eks"


def _tf_files(directory: Path) -> list[Path]:
    return sorted(p for p in directory.glob("*.tf") if p.is_file())


def _combined_tf(directory: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in _tf_files(directory))


def _all_tf_text() -> str:
    parts: list[str] = []
    for root in (BOOTSTRAP_DIR, PERSISTENT_DIR, EKS_DIR):
        parts.append(_combined_tf(root))
    return "\n".join(parts)


def test_all_three_roots_have_required_files() -> None:
    expected_bootstrap = {"versions.tf", "variables.tf", "main.tf", "outputs.tf", "terraform.tfvars.example"}
    expected_persistent = {
        "versions.tf",
        "variables.tf",
        "main.tf",
        "iam.tf",
        "lambda.tf",
        "storage_and_trail.tf",
        "outputs.tf",
        "terraform.tfvars.example",
    }
    expected_eks = {"versions.tf", "variables.tf", "main.tf", "outputs.tf", "terraform.tfvars.example"}

    assert expected_bootstrap.issubset({p.name for p in BOOTSTRAP_DIR.iterdir()})
    assert expected_persistent.issubset({p.name for p in PERSISTENT_DIR.iterdir()})
    assert expected_eks.issubset({p.name for p in EKS_DIR.iterdir()})


def test_zero_em_dashes_across_terraform_files() -> None:
    offenders: list[str] = []
    for path in sorted(TF_ROOT.rglob("*")):
        if not path.is_file() or ".terraform" in path.parts or ".build" in path.parts:
            continue
        if path.suffix in {".tf", ".tfvars", ".example"}:
            if "\u2014" in path.read_text(encoding="utf-8"):
                offenders.append(str(path))
    assert offenders == [], f"Em dashes found in Terraform files: {offenders}"


def test_pinned_registry_modules() -> None:
    persistent_main = (PERSISTENT_DIR / "main.tf").read_text(encoding="utf-8")
    eks_main = (EKS_DIR / "main.tf").read_text(encoding="utf-8")

    vpc_mod = re.search(
        r'source\s*=\s*"terraform-aws-modules/vpc/aws"\s+version\s*=\s*"(\d+\.\d+\.\d+)"',
        persistent_main,
    )
    eks_mod = re.search(
        r'source\s*=\s*"terraform-aws-modules/eks/aws"\s+version\s*=\s*"(\d+\.\d+\.\d+)"',
        eks_main,
    )
    assert vpc_mod is not None, "terraform-aws-modules/vpc/aws must have an exact pinned version"
    assert eks_mod is not None, "terraform-aws-modules/eks/aws must have an exact pinned version"


def test_vpc_and_endpoint_cost_guardrails() -> None:
    persistent_text = _combined_tf(PERSISTENT_DIR)

    assert 'default     = "10.20.0.0/16"' in persistent_text or '"10.20.0.0/16"' in persistent_text
    assert re.search(r"enable_nat_gateway\s*=\s*false", persistent_text)
    assert re.search(r"single_nat_gateway\s*=\s*false", persistent_text)
    assert re.search(r"one_nat_gateway_per_az\s*=\s*false", persistent_text)
    assert not re.search(r'vpc_endpoint_type\s*=\s*"Interface"', persistent_text)
    assert re.search(r'vpc_endpoint_type\s*=\s*"Gateway"', persistent_text)
    assert 'com.amazonaws.${var.aws_region}.s3' in persistent_text


def test_no_prohibited_services_or_controls() -> None:
    all_tf = _all_tf_text()
    all_tf_code_only = "\n".join(
        line for line in all_tf.splitlines() if not line.lstrip().startswith("#")
    )

    assert not re.search(r"object_lock_enabled\s*=\s*true", all_tf_code_only)
    assert "aws_s3_bucket_object_lock_configuration" not in all_tf_code_only
    assert "aws_config_" not in all_tf_code_only
    assert "enablePolicyEventLogs" not in all_tf_code_only
    assert "enableNetworkPolicy" not in all_tf_code_only
    assert "kyverno" not in all_tf_code_only.lower()
    assert "cosign" not in all_tf_code_only.lower()

    lambda_tf = (PERSISTENT_DIR / "lambda.tf").read_text(encoding="utf-8")
    assert "vpc_config" not in lambda_tf


def test_eks_security_and_cost_settings() -> None:
    eks_main = (EKS_DIR / "main.tf").read_text(encoding="utf-8")
    eks_vars = (EKS_DIR / "variables.tf").read_text(encoding="utf-8")

    assert re.search(r'cluster_version\s*=\s*"1\.32"', eks_main)
    assert re.search(r'ami_type\s*=\s*"AL2023_x86_64_STANDARD"', eks_main)
    assert re.search(r"http_put_response_hop_limit\s*=\s*1", eks_main)
    assert re.search(r'http_tokens\s*=\s*"required"', eks_main)
    assert re.search(r"min_size\s*=\s*0", eks_main)
    assert re.search(r"enable_irsa\s*=\s*false", eks_main)
    assert "eks-pod-identity-agent" in eks_main
    assert eks_main.count('resource "aws_eks_pod_identity_association"') == 2
    assert "0.0.0.0/0" in eks_vars
    assert "validation" in eks_vars
    assert "ingress" not in "\n".join(
        line for line in eks_main.splitlines() if not line.lstrip().startswith("#")
    )


def test_persistent_iam_least_privilege_boundaries() -> None:
    iam_tf = (PERSISTENT_DIR / "iam.tf").read_text(encoding="utf-8")

    # Watcher policy document must grant ONLY lambda:InvokeFunction and zero iam: actions.
    watcher_block = re.search(
        r'data "aws_iam_policy_document" "containment_watcher" \{(.*?)\n\}',
        iam_tf,
        re.DOTALL,
    )
    assert watcher_block is not None
    watcher_body = watcher_block.group(1)
    assert "lambda:InvokeFunction" in watcher_body
    assert "aws_lambda_function.revoker.arn" in watcher_body
    assert "iam:" not in watcher_body.lower()

    # Revoker policy document must scope IAM inline policy actions strictly to role/lab-victim-*.
    revoker_block = re.search(
        r'data "aws_iam_policy_document" "lambda_revoker" \{(.*?)\n\}',
        iam_tf,
        re.DOTALL,
    )
    assert revoker_block is not None
    revoker_body = revoker_block.group(1)
    for action in ("iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy"):
        assert action in revoker_body
    assert "role/lab-victim-*" in revoker_body
    assert 'resources = ["*"]' not in revoker_body


def test_bootstrap_iam_explicit_deny_guardrails() -> None:
    bootstrap_text = _combined_tf(BOOTSTRAP_DIR)

    assert "cowrie-sensor-01" in bootstrap_text
    assert "aliasseal" in bootstrap_text
    assert "gateledger" in bootstrap_text
    assert "10.10.0.0/16" in bootstrap_text
    assert "172.31.0.0/16" in bootstrap_text
    assert "protected_vpc_ids" in bootstrap_text
    assert "protected_instance_ids" in bootstrap_text
    assert "ec2:CreateNatGateway" in bootstrap_text
    assert "config:*" in bootstrap_text
    assert "s3:PutObjectLockConfiguration" in bootstrap_text
    assert "ec2:CreateVpcEndpoint" in bootstrap_text
    assert "ec2:VpceServiceName" in bootstrap_text
    assert "subnet/*" in bootstrap_text
    assert "ec2:VpcEndpointType" not in bootstrap_text
    assert "aws_iam_access_key" not in "\n".join(
        line for line in bootstrap_text.splitlines() if not line.lstrip().startswith("#")
    )


def test_cloudtrail_and_bait_bucket_controls() -> None:
    storage_tf = (PERSISTENT_DIR / "storage_and_trail.tf").read_text(encoding="utf-8")

    assert re.search(r"enable_log_file_validation\s*=\s*true", storage_tf)
    assert re.search(r"include_global_service_events\s*=\s*true", storage_tf)
    assert re.search(r"is_multi_region_trail\s*=\s*false", storage_tf)
    assert 'type   = "AWS::S3::Object"' in storage_tf
    assert '"${aws_s3_bucket.bait.arn}/"' in storage_tf
    assert "aws:SourceVpce" in storage_tf
    assert "StringNotEquals" in storage_tf
    assert "Null" in storage_tf
    assert "enable_bait_source_vpce_policy" in storage_tf
    assert "bait/canary.txt" in storage_tf
    assert "aws:SourceArn" in storage_tf
    assert "aws:SourceAccount" in storage_tf


def test_terraform_fmt_check_passes() -> None:
    terraform_bin = shutil.which("terraform")
    if terraform_bin is None:
        return
    result = subprocess.run(
        [terraform_bin, "fmt", "-check", "-recursive", str(TF_ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"terraform fmt check failed:\n{result.stdout}\n{result.stderr}"
