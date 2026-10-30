# Input variables for the Arbiter AKS infrastructure.

variable "location" {
  description = "Azure region for all resources."
  type        = string
  default     = "eastus"
}

variable "prefix" {
  description = "Name prefix applied to all resources."
  type        = string
  default     = "arbiter"
}

variable "environment" {
  description = "Deployment environment name, for example prod or staging."
  type        = string
  default     = "prod"
}

variable "kubernetes_version" {
  description = "AKS Kubernetes version."
  type        = string
  default     = "1.29"
}

variable "system_node_count" {
  description = "Node count for the system node pool."
  type        = number
  default     = 2
}

variable "gpu_node_count" {
  description = "Node count for the optional GPU node pool that hosts guardrail."
  type        = number
  default     = 0
}

variable "postgres_sku" {
  description = "SKU for the flexible Postgres server."
  type        = string
  default     = "GP_Standard_D2ds_v4"
}

variable "postgres_admin_password" {
  description = "Admin password for Postgres. Provide via a secret, never commit it."
  type        = string
  sensitive   = true
}
