# ---------------------------------------------------------------------------
# Shared EKS Pod Identity trust policy
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "eks_pod_identity_trust" {
  statement {
    sid     = "AllowEksPodIdentityAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole", "sts:TagSession"]

    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

# ---------------------------------------------------------------------------
# 1. lab-victim-app (read-only on bait bucket + KMS decrypt, zero iam:*)
# ---------------------------------------------------------------------------
resource "aws_iam_role" "victim_app" {
  name               = "lab-victim-app"
  description        = "EKS Pod Identity role for victim-app demo workload (read-only bait bucket access)."
  assume_role_policy = data.aws_iam_policy_document.eks_pod_identity_trust.json

  tags = {
    Name = "lab-victim-app"
    Tier = "demo-workload"
  }
}

data "aws_iam_policy_document" "victim_app" {
  statement {
    sid       = "ListBaitBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.bait.arn]
  }

  statement {
    sid       = "ReadBaitObjects"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.bait.arn}/*"]
  }

  statement {
    sid       = "DecryptBaitObjects"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.lab.arn]
  }
}

resource "aws_iam_role_policy" "victim_app" {
  name   = "lab-victim-app-bait-read"
  role   = aws_iam_role.victim_app.id
  policy = data.aws_iam_policy_document.victim_app.json
}

# ---------------------------------------------------------------------------
# 2. lab-containment-watcher (strictly ONLY lambda:InvokeFunction, zero iam:*)
# ---------------------------------------------------------------------------
resource "aws_iam_role" "containment_watcher" {
  name               = "lab-containment-watcher"
  description        = "EKS Pod Identity role for containment-watcher pod (invoke revoker Lambda only)."
  assume_role_policy = data.aws_iam_policy_document.eks_pod_identity_trust.json

  tags = {
    Name = "lab-containment-watcher"
    Tier = "containment-watcher"
  }
}

data "aws_iam_policy_document" "containment_watcher" {
  statement {
    sid       = "InvokeRevokerLambdaOnly"
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.revoker.arn]
  }
}

resource "aws_iam_role_policy" "containment_watcher" {
  name   = "lab-containment-watcher-invoke-revoker"
  role   = aws_iam_role.containment_watcher.id
  policy = data.aws_iam_policy_document.containment_watcher.json
}

# ---------------------------------------------------------------------------
# 3. lab-lambda-revoker (out-of-cluster IAM inline Deny writer on lab-victim-*)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "lambda_revoker_trust" {
  statement {
    sid     = "AllowLambdaAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda_revoker" {
  name               = "lab-lambda-revoker"
  description        = "Out-of-cluster Lambda execution role scoped strictly to inline policy management on lab-victim-* roles."
  assume_role_policy = data.aws_iam_policy_document.lambda_revoker_trust.json

  tags = {
    Name = "lab-lambda-revoker"
    Tier = "containment-revoker"
  }
}

data "aws_iam_policy_document" "lambda_revoker" {
  statement {
    sid    = "ManageVictimRoleInlineDenyPolicy"
    effect = "Allow"
    actions = [
      "iam:PutRolePolicy",
      "iam:GetRolePolicy",
      "iam:DeleteRolePolicy"
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:role/lab-victim-*"]
  }

  statement {
    sid    = "WriteRevokerCloudWatchLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.revoker.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda_revoker" {
  name   = "lab-lambda-revoker-scoped-iam"
  role   = aws_iam_role.lambda_revoker.id
  policy = data.aws_iam_policy_document.lambda_revoker.json
}
