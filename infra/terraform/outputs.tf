# Outputs consumed by CD pipelines and operators.

output "resource_group" {
  description = "Name of the resource group."
  value       = azurerm_resource_group.this.name
}

output "aks_cluster_name" {
  description = "Name of the AKS cluster."
  value       = azurerm_kubernetes_cluster.this.name
}

output "postgres_fqdn" {
  description = "Fully qualified domain name of the Postgres server."
  value       = azurerm_postgresql_flexible_server.this.fqdn
}

output "redis_hostname" {
  description = "Hostname of the Redis cache."
  value       = azurerm_redis_cache.this.hostname
}

output "redis_primary_key" {
  description = "Primary access key for Redis."
  value       = azurerm_redis_cache.this.primary_access_key
  sensitive   = true
}
