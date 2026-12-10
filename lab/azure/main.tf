# cloudtriage lab for Azure: one misconfiguration per check, next to a resource
# that is configured correctly. Run it ONLY in a sandbox subscription. The
# public container is empty.

terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}

variable "location" {
  description = "Azure region. Azure for Students only allows a few: use one your subscription accepts."
  type        = string
  default     = "westeurope"
}

data "azurerm_client_config" "current" {}

locals {
  subscription_id = data.azurerm_client_config.current.subscription_id
  # Storage account names are global, 3-24 lowercase letters and digits.
  suffix = substr(md5(local.subscription_id), 0, 10)
}

resource "azurerm_resource_group" "lab" {
  name     = "cloudtriage-lab"
  location = var.location
  tags = {
    Project = "cloudtriage-lab"
  }
}

# --- account-public / container-public -----------------------------------------

resource "azurerm_storage_account" "public" {
  name                            = "ctlabpub${local.suffix}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_container" "public" {
  name                  = "public-blobs"
  storage_account_id    = azurerm_storage_account.public.id
  container_access_type = "blob"
}

resource "azurerm_storage_account" "private" {
  name                            = "ctlabprv${local.suffix}"
  resource_group_name             = azurerm_resource_group.lab.name
  location                        = azurerm_resource_group.lab.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
}

resource "azurerm_storage_container" "private" {
  name                  = "private-blobs"
  storage_account_id    = azurerm_storage_account.private.id
  container_access_type = "private"
}

# --- What cloudtriage must report ----------------------------------------------

output "expected_findings" {
  description = "Finding ids that cloudtriage must report for this lab."
  value = [
    "azure-account-public-${local.subscription_id}-${azurerm_storage_account.public.name}",
    "azure-container-public-${local.subscription_id}-${azurerm_storage_account.public.name}-${azurerm_storage_container.public.name}",
  ]
}

output "lab_resources" {
  description = "Every lab resource: a finding that names one and is not expected is a false positive."
  value = [
    azurerm_storage_account.public.name,
    azurerm_storage_account.private.name,
  ]
}
