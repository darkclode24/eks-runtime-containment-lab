output "vpc_id" {
  description = "Isolated lab VPC ID (10.20.0.0/16)."
  value       = module.vpc.vpc_id
}

output "public_subnet_ids" {
  description = "Public subnet IDs inside 10.20.0.0/16."
  value       = module.vpc.public_subnets
}

output "s3_gateway_vpce_id" {
  description = "USD 0 S3 Gateway VPC Endpoint ID."
  value       = aws_vpc_endpoint.s3_gateway.id
}

output "telemetry_bucket_name" {
  description = "Telemetry archive S3 bucket name."
  value       = aws_s3_bucket.telemetry.id
}

output "cloudtrail_bucket_name" {
  description = "CloudTrail audit logs S3 bucket name."
  value       = aws_s3_bucket.cloudtrail.id
}

output "bait_bucket_name" {
  description = "Bait S3 bucket name."
  value       = aws_s3_bucket.bait.id
}

output "bait_bucket_arn" {
  description = "Bait S3 bucket ARN."
  value       = aws_s3_bucket.bait.arn
}

output "kms_key_arn" {
  description = "Customer-managed KMS key ARN."
  value       = aws_kms_key.lab.arn
}

output "victim_role_arn" {
  description = "IAM role ARN for victim-app EKS Pod Identity association."
  value       = aws_iam_role.victim_app.arn
}

output "watcher_role_arn" {
  description = "IAM role ARN for containment-watcher EKS Pod Identity association."
  value       = aws_iam_role.containment_watcher.arn
}

output "revoker_lambda_arn" {
  description = "ARN of the out-of-cluster non-VPC Lambda IAM revoker."
  value       = aws_lambda_function.revoker.arn
}

output "ecr_victim_repo_url" {
  description = "ECR repository URL for lab-victim-app."
  value       = aws_ecr_repository.victim_app.repository_url
}

output "ecr_watcher_repo_url" {
  description = "ECR repository URL for lab-containment-watcher."
  value       = aws_ecr_repository.containment_watcher.repository_url
}

output "cloudtrail_arn" {
  description = "ARN of the dedicated lab CloudTrail trail."
  value       = aws_cloudtrail.lab.arn
}
