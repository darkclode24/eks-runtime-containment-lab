variable "aws_region" {
  description = "Target AWS Region for persistent lab infrastructure."
  type        = string
  default     = "ap-southeast-3"
}

variable "name_prefix" {
  description = "Short prefix used for lab resource names."
  type        = string
  default     = "lab"
}

variable "vpc_cidr" {
  description = "Isolated VPC CIDR allocated strictly outside existing 10.10.0.0/16 and 172.31.0.0/16 VPCs."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = var.vpc_cidr == "10.20.0.0/16"
    error_message = "vpc_cidr must remain 10.20.0.0/16 per the isolated lab network allocation."
  }
}

variable "azs" {
  description = "Availability Zones for the two public subnets."
  type        = list(string)
  default     = ["ap-southeast-3a", "ap-southeast-3b"]
}

variable "public_subnets" {
  description = "Public subnet CIDRs inside 10.20.0.0/16 (zero NAT Gateways)."
  type        = list(string)
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
}

variable "enable_bait_source_vpce_policy" {
  description = "Toggle the aws:SourceVpce Deny condition on the bait bucket policy for paired bypass vs blocked tests."
  type        = bool
  default     = true
}

variable "s3_force_destroy" {
  description = "Allow terraform destroy to delete lab S3 buckets containing test telemetry and CloudTrail logs."
  type        = bool
  default     = true
}

variable "revoker_dry_run" {
  description = "When true, the out-of-cluster Lambda revoker validates and logs decisions without writing IAM Deny policies."
  type        = bool
  default     = false
}

variable "revoker_max_revocations_per_minute" {
  description = "Circuit-breaker limit for IAM pod-UID revocations per minute."
  type        = number
  default     = 5
}

variable "revoker_max_denied_uids" {
  description = "Maximum number of pod UIDs stored inside the single fixed-name inline Deny policy."
  type        = number
  default     = 20
}
