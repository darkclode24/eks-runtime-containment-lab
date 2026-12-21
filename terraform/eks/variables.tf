variable "aws_region" {
  description = "Target AWS Region for the EKS cluster."
  type        = string
  default     = "ap-southeast-3"
}

variable "cluster_name" {
  description = "Name of the ephemeral EKS cluster."
  type        = string
  default     = "eks-runtime-containment-lab"
}

variable "vpc_id" {
  description = "VPC ID output from terraform/persistent."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs output from terraform/persistent (zero NAT Gateways)."
  type        = list(string)
}

variable "builder_public_cidr" {
  description = "Single /32 (or tightly scoped) public CIDR allowed to reach the EKS API endpoint."
  type        = string

  validation {
    condition     = can(cidrhost(var.builder_public_cidr, 0)) && var.builder_public_cidr != "0.0.0.0/0" && var.builder_public_cidr != "::/0"
    error_message = "builder_public_cidr must be a valid CIDR block and must not be 0.0.0.0/0 or ::/0."
  }
}

variable "node_desired_size" {
  description = "Desired worker node count. Set to 0 between active test sessions to stop EC2 charges."
  type        = number
  default     = 1

  validation {
    condition     = var.node_desired_size >= 0 && var.node_desired_size <= 2
    error_message = "node_desired_size must be between 0 and 2."
  }
}

variable "victim_role_arn" {
  description = "IAM role ARN output from terraform/persistent for the victim-app Pod Identity association."
  type        = string
}

variable "watcher_role_arn" {
  description = "IAM role ARN output from terraform/persistent for the containment-watcher Pod Identity association."
  type        = string
}

variable "workload_namespace" {
  description = "Dedicated Kubernetes namespace for the demo workload and watcher pod."
  type        = string
  default     = "victim-app"
}
