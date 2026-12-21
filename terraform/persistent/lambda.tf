# ---------------------------------------------------------------------------
# Out-of-cluster non-VPC Lambda IAM revoker (zero VPC ENIs)
# ---------------------------------------------------------------------------
data "archive_file" "revoker" {
  type        = "zip"
  source_file = "${path.module}/../../lambda/revoker/handler.py"
  output_path = "${path.module}/.build/revoker.zip"
}

resource "aws_cloudwatch_log_group" "revoker" {
  name              = "/aws/lambda/${local.revoker_function_name}"
  retention_in_days = 7

  tags = {
    Name = "/aws/lambda/${local.revoker_function_name}"
  }
}

resource "aws_lambda_function" "revoker" {
  function_name    = local.revoker_function_name
  description      = "Out-of-cluster non-VPC IAM revoker writing pod-UID Deny policies on lab-victim-* roles."
  role             = aws_iam_role.lambda_revoker.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.revoker.output_path
  source_code_hash = data.archive_file.revoker.output_base64sha256
  memory_size      = 128
  timeout          = 10

  environment {
    variables = {
      DRY_RUN                    = tostring(var.revoker_dry_run)
      MAX_REVOCATIONS_PER_MINUTE = tostring(var.revoker_max_revocations_per_minute)
      MAX_DENIED_UIDS            = tostring(var.revoker_max_denied_uids)
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.revoker,
    aws_iam_role_policy.lambda_revoker
  ]

  tags = {
    Name = local.revoker_function_name
  }
}

# ---------------------------------------------------------------------------
# ECR repositories for victim-app and containment-watcher images
# ---------------------------------------------------------------------------
locals {
  ecr_lifecycle_policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep last 5 images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 5
        }
        action = {
          type = "expire"
        }
      }
    ]
  })
}

resource "aws_ecr_repository" "victim_app" {
  name                 = "lab-victim-app"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  tags = {
    Name = "lab-victim-app"
  }
}

resource "aws_ecr_lifecycle_policy" "victim_app" {
  repository = aws_ecr_repository.victim_app.name
  policy     = local.ecr_lifecycle_policy
}

resource "aws_ecr_repository" "containment_watcher" {
  name                 = "lab-containment-watcher"
  image_tag_mutability = "MUTABLE"
  force_delete         = true

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }

  tags = {
    Name = "lab-containment-watcher"
  }
}

resource "aws_ecr_lifecycle_policy" "containment_watcher" {
  repository = aws_ecr_repository.containment_watcher.name
  policy     = local.ecr_lifecycle_policy
}
