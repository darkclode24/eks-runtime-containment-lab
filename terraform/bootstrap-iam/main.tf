data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  protected_vpc_arns = [
    for vpc_id in var.protected_vpc_ids :
    "arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:vpc/${vpc_id}"
  ]

  protected_instance_arns = [
    for instance_id in var.protected_instance_ids :
    "arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:instance/${instance_id}"
  ]
}

# Dedicated non-root IAM user. Do not create aws_iam_access_key in Terraform
# so static secret material is never written to Terraform state.
resource "aws_iam_user" "deployer" {
  name = var.deployer_user_name
  path = "/lab/"

  tags = {
    Name    = var.deployer_user_name
    Purpose = "non-root-lab-bootstrap"
  }
}

data "aws_iam_policy_document" "deployer_assume_role" {
  statement {
    sid     = "AllowDeployerUserAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole", "sts:TagSession"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_user.deployer.arn]
    }

    dynamic "condition" {
      for_each = var.require_mfa_for_assume_role ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "deployer" {
  name               = var.deployer_role_name
  path               = "/"
  description        = "Non-root deployment role for the EKS runtime containment lab with explicit blast-radius guardrails."
  assume_role_policy = data.aws_iam_policy_document.deployer_assume_role.json

  tags = {
    Name    = var.deployer_role_name
    Purpose = "non-root-lab-deployment"
  }
}

data "aws_iam_policy_document" "user_assume_deployer_role" {
  statement {
    sid       = "AssumeLabDeployerRole"
    effect    = "Allow"
    actions   = ["sts:AssumeRole", "sts:TagSession"]
    resources = [aws_iam_role.deployer.arn]
  }
}

resource "aws_iam_user_policy" "assume_deployer_role" {
  name   = "lab-assume-deployer-role"
  user   = aws_iam_user.deployer.name
  policy = data.aws_iam_policy_document.user_assume_deployer_role.json
}

# Explicit Deny guardrails protecting existing account workloads and enforcing
# cost/scope boundaries. Attached to both the deployer user and deployer role.
data "aws_iam_policy_document" "explicit_guardrails" {
  statement {
    sid    = "DenyMutationsOnCowrieSensorByTag"
    effect = "Deny"
    actions = [
      "ec2:TerminateInstances",
      "ec2:StopInstances",
      "ec2:StartInstances",
      "ec2:RebootInstances",
      "ec2:ModifyInstanceAttribute",
      "ec2:ModifyInstanceMetadataOptions",
      "ec2:ModifyInstanceCreditSpecification",
      "ec2:CreateTags",
      "ec2:DeleteTags",
      "ec2:DetachVolume",
      "ec2:DeleteVolume",
      "ec2:ModifySecurityGroupRules",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:DeleteSecurityGroup",
      "ec2:DisassociateIamInstanceProfile",
      "ec2:ReplaceIamInstanceProfileAssociation",
      "ec2:AssociateAddress",
      "ec2:DisassociateAddress",
      "ec2:ReleaseAddress"
    ]
    resources = ["*"]

    condition {
      test     = "StringEqualsIgnoreCase"
      variable = "ec2:ResourceTag/Name"
      values   = [var.protected_instance_name]
    }
  }

  dynamic "statement" {
    for_each = length(local.protected_instance_arns) > 0 ? [1] : []
    content {
      sid    = "DenyMutationsOnProtectedInstanceIds"
      effect = "Deny"
      actions = [
        "ec2:TerminateInstances",
        "ec2:StopInstances",
        "ec2:StartInstances",
        "ec2:RebootInstances",
        "ec2:ModifyInstanceAttribute",
        "ec2:ModifyInstanceMetadataOptions",
        "ec2:CreateTags",
        "ec2:DeleteTags",
        "ec2:DisassociateIamInstanceProfile",
        "ec2:ReplaceIamInstanceProfileAssociation"
      ]
      resources = local.protected_instance_arns
    }
  }

  statement {
    sid       = "DenyExistingCloudFormationStacks"
    effect    = "Deny"
    actions   = ["cloudformation:*"]
    resources = var.protected_stack_patterns
  }

  statement {
    sid       = "DenyExistingS3Buckets"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = var.protected_bucket_patterns
  }

  dynamic "statement" {
    for_each = length(local.protected_vpc_arns) > 0 ? [1] : []
    content {
      sid    = "DenyProtectedVpcResources"
      effect = "Deny"
      actions = [
        "ec2:DeleteVpc",
        "ec2:ModifyVpcAttribute",
        "ec2:AssociateVpcCidrBlock",
        "ec2:DisassociateVpcCidrBlock",
        "ec2:CreateSubnet",
        "ec2:DeleteSubnet",
        "ec2:ModifySubnetAttribute",
        "ec2:CreateRouteTable",
        "ec2:DeleteRouteTable",
        "ec2:CreateRoute",
        "ec2:ReplaceRoute",
        "ec2:DeleteRoute",
        "ec2:DetachInternetGateway",
        "ec2:DeleteInternetGateway",
        "ec2:CreateSecurityGroup",
        "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifySecurityGroupRules"
      ]
      resources = local.protected_vpc_arns
    }
  }

  dynamic "statement" {
    for_each = length(local.protected_vpc_arns) > 0 ? [1] : []
    content {
      sid    = "DenyResourcesInsideProtectedVpcs"
      effect = "Deny"
      actions = [
        "ec2:CreateSubnet",
        "ec2:CreateRouteTable",
        "ec2:CreateSecurityGroup",
        "ec2:CreateVpcEndpoint",
        "ec2:RunInstances"
      ]
      resources = ["*"]

      condition {
        test     = "StringEquals"
        variable = "ec2:Vpc"
        values   = local.protected_vpc_arns
      }
    }
  }

  statement {
    sid    = "DenyProtectedVpcCidrs"
    effect = "Deny"
    actions = [
      "ec2:CreateVpc",
      "ec2:CreateSubnet",
      "ec2:AssociateVpcCidrBlock"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "ec2:CidrBlock"
      values   = var.protected_vpc_cidrs
    }
  }

  statement {
    sid    = "DenyProhibitedCostAndScopeActions"
    effect = "Deny"
    actions = [
      "ec2:CreateNatGateway",
      "config:*",
      "s3:PutObjectLockConfiguration"
    ]
    resources = ["*"]
  }

  # Interface VPC endpoints always attach to subnet/* resources, while S3 Gateway
  # endpoints attach only to route-table/* resources. Denying subnet/* on
  # CreateVpcEndpoint plus requiring ec2:VpceServiceName = S3 blocks all
  # paid Interface endpoints without blocking the USD 0 S3 Gateway endpoint.
  statement {
    sid       = "DenyInterfaceVpcEndpointsOnSubnets"
    effect    = "Deny"
    actions   = ["ec2:CreateVpcEndpoint"]
    resources = ["arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:subnet/*"]
  }

  statement {
    sid       = "DenyNonS3GatewayVpcEndpoints"
    effect    = "Deny"
    actions   = ["ec2:CreateVpcEndpoint"]
    resources = ["arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:vpc-endpoint/*"]

    condition {
      test     = "StringNotEqualsIfExists"
      variable = "ec2:VpceServiceName"
      values   = ["com.amazonaws.${var.aws_region}.s3"]
    }
  }

  statement {
    sid       = "DenyVpcEndpointWithoutServiceName"
    effect    = "Deny"
    actions   = ["ec2:CreateVpcEndpoint"]
    resources = ["arn:${local.partition}:ec2:${var.aws_region}:${local.account_id}:vpc-endpoint/*"]

    condition {
      test     = "Null"
      variable = "ec2:VpceServiceName"
      values   = ["true"]
    }
  }
}

resource "aws_iam_policy" "explicit_guardrails" {
  name        = "lab-eks-explicit-deny-guardrails"
  path        = "/lab/"
  description = "Explicit Deny guardrails protecting cowrie-sensor-01, aliasseal, gateledger, existing VPCs, and cost boundaries."
  policy      = data.aws_iam_policy_document.explicit_guardrails.json
}

resource "aws_iam_user_policy_attachment" "deployer_signin_local_dev" {
  user       = aws_iam_user.deployer.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/SignInLocalDevelopmentAccess"
}

resource "aws_iam_user_policy_attachment" "deployer_guardrails" {
  user       = aws_iam_user.deployer.name
  policy_arn = aws_iam_policy.explicit_guardrails.arn
}

resource "aws_iam_role_policy_attachment" "deployer_guardrails" {
  role       = aws_iam_role.deployer.name
  policy_arn = aws_iam_policy.explicit_guardrails.arn
}

# Scoped deployment permissions for the persistent and eks Terraform roots.
# Explicit Deny policy above always overrides these Allow statements.
data "aws_iam_policy_document" "deployer_allow" {
  statement {
    sid    = "LabCoreRegionServices"
    effect = "Allow"
    actions = [
      "ec2:*",
      "eks:*",
      "ecr:*",
      "cloudtrail:*",
      "kms:*",
      "logs:*",
      "s3:*",
      "ssm:GetParameter",
      "ssm:GetParameters",
      "autoscaling:Describe*",
      "autoscaling:UpdateAutoScalingGroup",
      "tag:GetResources"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [var.aws_region]
    }
  }

  statement {
    sid    = "LabGlobalReadAndDiscovery"
    effect = "Allow"
    actions = [
      "sts:GetCallerIdentity",
      "iam:Get*",
      "iam:List*"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "LabIamRoleAndPolicyLifecycle"
    effect = "Allow"
    actions = [
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:UpdateRole",
      "iam:UpdateRoleDescription",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:CreatePolicy",
      "iam:DeletePolicy",
      "iam:CreatePolicyVersion",
      "iam:DeletePolicyVersion",
      "iam:TagPolicy",
      "iam:UntagPolicy",
      "iam:CreateInstanceProfile",
      "iam:DeleteInstanceProfile",
      "iam:AddRoleToInstanceProfile",
      "iam:RemoveRoleFromInstanceProfile",
      "iam:TagInstanceProfile",
      "iam:CreateServiceLinkedRole"
    ]
    resources = [
      "arn:${local.partition}:iam::${local.account_id}:role/lab-*",
      "arn:${local.partition}:iam::${local.account_id}:role/${var.lab_cluster_name}*",
      "arn:${local.partition}:iam::${local.account_id}:role/aws-service-role/*",
      "arn:${local.partition}:iam::${local.account_id}:policy/lab-*",
      "arn:${local.partition}:iam::${local.account_id}:policy/${var.lab_cluster_name}*",
      "arn:${local.partition}:iam::${local.account_id}:instance-profile/lab-*",
      "arn:${local.partition}:iam::${local.account_id}:instance-profile/${var.lab_cluster_name}*"
    ]
  }

  statement {
    sid    = "LabPassRoleScoped"
    effect = "Allow"
    actions = [
      "iam:PassRole"
    ]
    resources = [
      "arn:${local.partition}:iam::${local.account_id}:role/lab-*",
      "arn:${local.partition}:iam::${local.account_id}:role/${var.lab_cluster_name}*"
    ]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values = [
        "eks.amazonaws.com",
        "ec2.amazonaws.com",
        "lambda.amazonaws.com",
        "pods.eks.amazonaws.com"
      ]
    }
  }

  statement {
    sid    = "LabRevokerLambdaLifecycle"
    effect = "Allow"
    actions = [
      "lambda:*"
    ]
    resources = [
      "arn:${local.partition}:lambda:${var.aws_region}:${local.account_id}:function:lab-*"
    ]
  }
}

resource "aws_iam_policy" "deployer_allow" {
  name        = "lab-eks-deployer-scoped-allow"
  path        = "/lab/"
  description = "Scoped Allow policy for deploying the isolated EKS runtime containment lab in ap-southeast-3."
  policy      = data.aws_iam_policy_document.deployer_allow.json
}

resource "aws_iam_role_policy_attachment" "deployer_allow" {
  role       = aws_iam_role.deployer.name
  policy_arn = aws_iam_policy.deployer_allow.arn
}
