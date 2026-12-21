data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  account_id            = data.aws_caller_identity.current.account_id
  partition             = data.aws_partition.current.partition
  cloudtrail_name       = "${var.name_prefix}-eks-runtime-trail"
  cloudtrail_arn        = "arn:${local.partition}:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.cloudtrail_name}"
  revoker_function_name = "${var.name_prefix}-iam-revoker"
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.17.0"

  name = "${var.name_prefix}-eks-runtime-vpc"
  cidr = var.vpc_cidr

  azs                     = var.azs
  public_subnets          = var.public_subnets
  map_public_ip_on_launch = true

  enable_dns_hostnames = true
  enable_dns_support   = true

  # Zero NAT Gateways and zero VPC Interface Endpoints to stay under budget.
  enable_nat_gateway     = false
  single_nat_gateway     = false
  one_nat_gateway_per_az = false

  tags = {
    Name = "${var.name_prefix}-eks-runtime-vpc"
    Path = "lean-containment"
  }
}

# USD 0 S3 Gateway VPC Endpoint attached to public route tables for aws:SourceVpce binding.
resource "aws_vpc_endpoint" "s3_gateway" {
  vpc_id            = module.vpc.vpc_id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = module.vpc.public_route_table_ids

  tags = {
    Name = "${var.name_prefix}-s3-gateway-vpce"
  }
}
