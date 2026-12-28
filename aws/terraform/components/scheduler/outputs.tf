output "nat_function_name" {
  description = "Function that the deploy NAT step invokes."
  value       = module.nat_function.function_name
}

output "nat_gateway_name" {
  description = "Name tag of the NAT gateway that the function creates."
  value       = module.nat_schedules.nat_gateway_name
}

output "schedule_names" {
  description = "Schedule names by action (on, off)."
  value       = module.nat_schedules.schedule_names
}
