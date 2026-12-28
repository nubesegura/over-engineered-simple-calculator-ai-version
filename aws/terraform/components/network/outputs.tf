output "vpc_id" {
  description = "VPC id."
  value       = module.vpc.vpc_id
}

output "private_subnet_ids" {
  description = "Private subnet ids, zone a first."
  value       = module.vpc.private_subnet_ids
}

output "nat_public_subnet_id" {
  description = "Public subnet (zone a) where the NAT scheduler creates the NAT gateway."
  value       = module.vpc.public_subnet_ids[0]
}

output "private_route_table_id" {
  description = "Private route table; its default route belongs to the NAT scheduler."
  value       = module.vpc.private_route_table_id
}

output "nat_eip_allocation_id" {
  description = "Allocation id of the Elastic IP of the NAT gateway."
  value       = module.vpc.nat_eip_allocation_id
}

output "api_security_group_id" {
  description = "Security group of the api function."
  value       = module.api_security_group.security_group_id
}

output "harness_security_group_id" {
  description = "Security group of the harness sessions."
  value       = module.harness_security_group.security_group_id
}

output "tool_security_group_id" {
  description = "Security group of the calculation tool function."
  value       = module.tool_security_group.security_group_id
}
