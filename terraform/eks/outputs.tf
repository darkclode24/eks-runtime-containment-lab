output "cluster_name" {
  description = "EKS cluster name."
  value       = module.eks.cluster_name
}

output "cluster_endpoint" {
  description = "EKS API server endpoint URL."
  value       = module.eks.cluster_endpoint
}

output "cluster_version" {
  description = "Kubernetes version deployed on the EKS cluster."
  value       = module.eks.cluster_version
}

output "cluster_certificate_authority_data" {
  description = "Base64-encoded cluster CA certificate."
  value       = module.eks.cluster_certificate_authority_data
}

output "node_security_group_id" {
  description = "Primary node security group ID managed by the EKS module."
  value       = module.eks.node_security_group_id
}

output "node_inbound_deny_all_sg_id" {
  description = "Dedicated inbound deny-all security group attached to worker nodes."
  value       = aws_security_group.node_inbound_deny_all.id
}

output "victim_pod_identity_association_arn" {
  description = "ARN of the EKS Pod Identity association for victim-app."
  value       = aws_eks_pod_identity_association.victim_app.association_arn
}

output "watcher_pod_identity_association_arn" {
  description = "ARN of the EKS Pod Identity association for containment-watcher."
  value       = aws_eks_pod_identity_association.containment_watcher.association_arn
}
