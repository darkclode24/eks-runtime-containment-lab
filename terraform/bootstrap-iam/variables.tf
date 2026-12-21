variable "aws_region" {
  description = "Target AWS Region for the EKS runtime containment lab."
  type        = string
  default     = "ap-southeast-3"
}

variable "deployer_user_name" {
  description = "Dedicated non-root IAM user name for lab deployments."
  type        = string
  default     = "lab-eks-deployer"
}

variable "deployer_role_name" {
  description = "Assumable non-root IAM role name used by Terraform and lab scripts."
  type        = string
  default     = "lab-eks-deployer-role"
}

variable "protected_instance_name" {
  description = "EC2 Name tag value for the existing honeypot sensor instance that must not be modified."
  type        = string
  default     = "cowrie-sensor-01"
}

variable "protected_instance_ids" {
  description = "Optional list of existing EC2 instance IDs (such as cowrie-sensor-01) protected by explicit Deny."
  type        = list(string)
  default     = []
}

variable "protected_vpc_ids" {
  description = "Existing VPC IDs (covering 10.10.0.0/16 and default 172.31.0.0/16) protected by explicit Deny."
  type        = list(string)
  default     = []
}

variable "protected_vpc_cidrs" {
  description = "Existing VPC CIDR blocks protected from modification or subnet creation."
  type        = list(string)
  default     = ["10.10.0.0/16", "172.31.0.0/16"]
}

variable "protected_stack_patterns" {
  description = "Existing CloudFormation stack ARN patterns protected by explicit Deny."
  type        = list(string)
  default = [
    "arn:aws:cloudformation:*:*:stack/aliasseal*",
    "arn:aws:cloudformation:*:*:stack/gateledger*"
  ]
}

variable "protected_bucket_patterns" {
  description = "Existing S3 bucket ARN patterns protected by explicit Deny."
  type        = list(string)
  default = [
    "arn:aws:s3:::aliasseal*",
    "arn:aws:s3:::aliasseal*/*",
    "arn:aws:s3:::gateledger*",
    "arn:aws:s3:::gateledger*/*"
  ]
}

variable "lab_cluster_name" {
  description = "EKS cluster name prefix used to scope iam:PassRole permissions."
  type        = string
  default     = "eks-runtime-containment-lab"
}

variable "require_mfa_for_assume_role" {
  description = "Set true to require MFA when lab-eks-deployer assumes lab-eks-deployer-role."
  type        = bool
  default     = false
}
