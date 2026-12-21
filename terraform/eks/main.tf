# Inbound deny-all Security Group attached to worker nodes alongside the EKS
# module node security group. In AWS, a Security Group with zero ingress rules
# denies all unsolicited inbound traffic from the public internet.
resource "aws_security_group" "node_inbound_deny_all" {
  name        = "${var.cluster_name}-node-inbound-deny-all"
  description = "Deny all unsolicited inbound traffic from the public internet to worker nodes."
  vpc_id      = var.vpc_id

  tags = {
    Name = "${var.cluster_name}-node-inbound-deny-all"
  }
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "20.33.1"

  cluster_name    = var.cluster_name
  cluster_version = "1.32"

  vpc_id     = var.vpc_id
  subnet_ids = var.public_subnet_ids

  cluster_endpoint_public_access       = true
  cluster_endpoint_private_access      = true
  cluster_endpoint_public_access_cidrs = [var.builder_public_cidr]

  # EKS Pod Identity only. Do not create a duplicate IRSA OIDC provider.
  enable_irsa = false

  # Keep control plane CloudWatch log streaming off to stay within the lab budget.
  cluster_enabled_log_types   = []
  create_cloudwatch_log_group = false

  enable_cluster_creator_admin_permissions = true

  # Explicitly omit enableNetworkPolicy and enablePolicyEventLogs on vpc-cni.
  cluster_addons = {
    eks-pod-identity-agent = {
      most_recent = true
    }
    vpc-cni = {
      most_recent = true
    }
    coredns = {
      most_recent = true
    }
    kube-proxy = {
      most_recent = true
    }
  }

  eks_managed_node_groups = {
    lab_nodes = {
      name     = "lab-nodes"
      ami_type = "AL2023_x86_64_STANDARD"
      # AWS Free Plan in ap-southeast-3 enforces free-tier-eligible=true instance types.
      # c7i-flex.large (x86_64, 2 vCPU, 4 GiB RAM, up to 29 pods) is verified eligible.
      instance_types = ["c7i-flex.large"]
      capacity_type  = "ON_DEMAND"

      # Supports scale-to-zero overnight between active test sessions.
      min_size     = 0
      max_size     = 2
      desired_size = var.node_desired_size

      vpc_security_group_ids = [aws_security_group.node_inbound_deny_all.id]

      # Enforce IMDSv2 with hop limit 1 so pods cannot reach EC2 instance credentials.
      metadata_options = {
        http_endpoint               = "enabled"
        http_tokens                 = "required"
        http_put_response_hop_limit = 1
      }
    }
  }

  tags = {
    Cluster = var.cluster_name
    Path    = "lean-containment"
  }
}

resource "aws_eks_pod_identity_association" "victim_app" {
  cluster_name    = module.eks.cluster_name
  namespace       = var.workload_namespace
  service_account = "victim-app"
  role_arn        = var.victim_role_arn
}

resource "aws_eks_pod_identity_association" "containment_watcher" {
  cluster_name    = module.eks.cluster_name
  namespace       = var.workload_namespace
  service_account = "containment-watcher"
  role_arn        = var.watcher_role_arn
}
