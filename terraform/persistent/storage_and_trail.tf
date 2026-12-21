data "aws_iam_policy_document" "kms_lab" {
  statement {
    sid       = "EnableAccountRootAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid    = "AllowCloudTrailEncryptLogs"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_kms_key" "lab" {
  description             = "Customer-managed KMS key for EKS runtime containment lab S3 buckets and CloudTrail logs."
  deletion_window_in_days = 7
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.kms_lab.json

  tags = {
    Name = "${var.name_prefix}-eks-runtime-kms"
  }
}

resource "aws_kms_alias" "lab" {
  name          = "alias/${var.name_prefix}-eks-runtime-lab"
  target_key_id = aws_kms_key.lab.key_id
}

# ---------------------------------------------------------------------------
# 1. Telemetry archive bucket (explicitly no S3 Object Lock)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "telemetry" {
  bucket        = "${var.name_prefix}-telemetry-${local.account_id}-${var.aws_region}"
  force_destroy = var.s3_force_destroy

  tags = {
    Name    = "${var.name_prefix}-telemetry"
    Purpose = "tetragon-telemetry-archive"
  }
}

resource "aws_s3_bucket_versioning" "telemetry" {
  bucket = aws_s3_bucket.telemetry.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry" {
  bucket = aws_s3_bucket.telemetry.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lab.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "telemetry" {
  bucket                  = aws_s3_bucket.telemetry.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "telemetry_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.telemetry.arn, "${aws_s3_bucket.telemetry.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "telemetry" {
  bucket = aws_s3_bucket.telemetry.id
  policy = data.aws_iam_policy_document.telemetry_bucket.json
}

# ---------------------------------------------------------------------------
# 2. CloudTrail logs bucket (explicitly no S3 Object Lock)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "cloudtrail" {
  bucket        = "${var.name_prefix}-cloudtrail-${local.account_id}-${var.aws_region}"
  force_destroy = var.s3_force_destroy

  tags = {
    Name    = "${var.name_prefix}-cloudtrail"
    Purpose = "cloudtrail-audit-logs"
  }
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lab.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "cloudtrail_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.cloudtrail.arn, "${aws_s3_bucket.cloudtrail.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "AWSCloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "AWSCloudTrailWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${local.account_id}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.cloudtrail_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = data.aws_iam_policy_document.cloudtrail_bucket.json
}

# ---------------------------------------------------------------------------
# 3. Bait bucket with toggleable aws:SourceVpce Deny (explicitly no Object Lock)
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "bait" {
  bucket        = "${var.name_prefix}-bait-${local.account_id}-${var.aws_region}"
  force_destroy = var.s3_force_destroy

  tags = {
    Name    = "${var.name_prefix}-bait"
    Purpose = "credential-pivot-bait"
  }
}

resource "aws_s3_bucket_versioning" "bait" {
  bucket = aws_s3_bucket.bait.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "bait" {
  bucket = aws_s3_bucket.bait.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.lab.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "bait" {
  bucket                  = aws_s3_bucket.bait.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "bait_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.bait.arn, "${aws_s3_bucket.bait.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # Scoped strictly to lab-victim-* principals so the Terraform deployer role
  # can always manage and destroy this bucket from outside the VPC.
  # Both StringNotEquals (wrong VPCE) and Null (public internet, missing key)
  # are enforced when enable_bait_source_vpce_policy is true.
  dynamic "statement" {
    for_each = var.enable_bait_source_vpce_policy ? [1] : []
    content {
      sid       = "DenyVictimOutsideS3GatewayVpce"
      effect    = "Deny"
      actions   = ["s3:GetObject", "s3:ListBucket"]
      resources = [aws_s3_bucket.bait.arn, "${aws_s3_bucket.bait.arn}/*"]

      principals {
        type        = "*"
        identifiers = ["*"]
      }

      condition {
        test     = "ArnLike"
        variable = "aws:PrincipalArn"
        values   = ["arn:${local.partition}:iam::${local.account_id}:role/lab-victim-*"]
      }

      condition {
        test     = "StringNotEquals"
        variable = "aws:SourceVpce"
        values   = [aws_vpc_endpoint.s3_gateway.id]
      }
    }
  }

  dynamic "statement" {
    for_each = var.enable_bait_source_vpce_policy ? [1] : []
    content {
      sid       = "DenyVictimWithoutS3GatewayVpce"
      effect    = "Deny"
      actions   = ["s3:GetObject", "s3:ListBucket"]
      resources = [aws_s3_bucket.bait.arn, "${aws_s3_bucket.bait.arn}/*"]

      principals {
        type        = "*"
        identifiers = ["*"]
      }

      condition {
        test     = "ArnLike"
        variable = "aws:PrincipalArn"
        values   = ["arn:${local.partition}:iam::${local.account_id}:role/lab-victim-*"]
      }

      condition {
        test     = "Null"
        variable = "aws:SourceVpce"
        values   = ["true"]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "bait" {
  bucket = aws_s3_bucket.bait.id
  policy = data.aws_iam_policy_document.bait_bucket.json
}

resource "aws_s3_object" "bait_canary" {
  bucket                 = aws_s3_bucket.bait.id
  key                    = "bait/canary.txt"
  content                = "LAB-NON-SECRET-CANARY:eks-runtime-containment-lab\n"
  content_type           = "text/plain"
  server_side_encryption = "aws:kms"
  kms_key_id             = aws_kms_key.lab.arn
}

# ---------------------------------------------------------------------------
# Free dedicated CloudTrail trail + 1 narrow S3 Data Event selector on bait bucket
# ---------------------------------------------------------------------------
resource "aws_cloudtrail" "lab" {
  name                          = local.cloudtrail_name
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  kms_key_id                    = aws_kms_key.lab.arn
  enable_log_file_validation    = true
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_logging                = true

  # Management events (captures iam:PutRolePolicy and STS/KMS/API probes).
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  # Single narrow S3 Data Event selector strictly on the bait bucket.
  event_selector {
    read_write_type           = "All"
    include_management_events = false

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.bait.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail]

  tags = {
    Name = local.cloudtrail_name
  }
}
