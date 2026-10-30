# Core Arbiter infrastructure on Azure: resource group, AKS with a system and an
# optional GPU node pool, a flexible Postgres server, and an Azure Cache for
# Redis instance. Application secrets are stored in Key Vault and mounted into
# the cluster via the secrets store CSI driver, configured outside this module.

locals {
  name = "${var.prefix}-${var.environment}"
  tags = {
    project     = "arbiter"
    environment = var.environment
    managed_by  = "terraform"
  }
}

resource "azurerm_resource_group" "this" {
  name     = "${local.name}-rg"
  location = var.location
  tags     = local.tags
}

resource "azurerm_kubernetes_cluster" "this" {
  name                = "${local.name}-aks"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  dns_prefix          = local.name
  kubernetes_version  = var.kubernetes_version
  tags                = local.tags

  default_node_pool {
    name                = "system"
    node_count          = var.system_node_count
    vm_size             = "Standard_D4s_v5"
    only_critical_addons_enabled = true
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin = "azure"
    network_policy = "calico"
  }
}

# Optional GPU node pool for the guardrail content safety model. Scaled to zero
# by default; set gpu_node_count to enable.
resource "azurerm_kubernetes_cluster_node_pool" "gpu" {
  count                 = var.gpu_node_count > 0 ? 1 : 0
  name                  = "gpu"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.this.id
  vm_size               = "Standard_NC6s_v3"
  node_count            = var.gpu_node_count
  node_taints           = ["nvidia.com/gpu=present:NoSchedule"]
  tags                  = local.tags
}

resource "azurerm_postgresql_flexible_server" "this" {
  name                   = "${local.name}-pg"
  resource_group_name    = azurerm_resource_group.this.name
  location               = azurerm_resource_group.this.location
  version                = "16"
  administrator_login    = "arbiter"
  administrator_password = var.postgres_admin_password
  sku_name               = var.postgres_sku
  storage_mb             = 32768
  zone                   = "1"
  tags                   = local.tags
}

resource "azurerm_postgresql_flexible_server_database" "arbiter" {
  name      = "arbiter"
  server_id = azurerm_postgresql_flexible_server.this.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

resource "azurerm_redis_cache" "this" {
  name                = "${local.name}-redis"
  location            = azurerm_resource_group.this.location
  resource_group_name = azurerm_resource_group.this.name
  capacity            = 1
  family              = "C"
  sku_name            = "Standard"
  minimum_tls_version = "1.2"
  tags                = local.tags
}
