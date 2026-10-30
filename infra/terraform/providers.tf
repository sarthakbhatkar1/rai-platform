# Provider configuration for the Arbiter AKS deployment.
# Backend state should be configured per environment, for example an Azure
# Storage Account. It is intentionally left as a partial config here so that
# init can supply it: terraform init -backend-config=backend.hcl

terraform {
  required_version = ">= 1.7"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.100"
    }
  }

  backend "azurerm" {}
}

provider "azurerm" {
  features {}
}
