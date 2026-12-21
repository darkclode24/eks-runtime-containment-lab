output "deployer_user_name" {
  description = "Dedicated non-root IAM deployment user name."
  value       = aws_iam_user.deployer.name
}

output "deployer_user_arn" {
  description = "Dedicated non-root IAM deployment user ARN."
  value       = aws_iam_user.deployer.arn
}

output "deployer_role_name" {
  description = "Assumable non-root IAM deployment role name."
  value       = aws_iam_role.deployer.name
}

output "deployer_role_arn" {
  description = "Assumable non-root IAM deployment role ARN."
  value       = aws_iam_role.deployer.arn
}

output "guardrails_policy_arn" {
  description = "ARN of the explicit Deny guardrails policy attached to the deployer user and role."
  value       = aws_iam_policy.explicit_guardrails.arn
}
