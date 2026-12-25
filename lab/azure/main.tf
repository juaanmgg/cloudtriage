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

# --- nsg-open-ssh / nsg-open-rdp -----------------------------------------------

resource "azurerm_network_security_group" "open_admin" {
  name                = "cloudtriage-lab-open-admin"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule {
    name                       = "ssh-from-internet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "rdp-from-anywhere"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# SSH allowed from anywhere, but a higher-priority Deny for the Internet wins:
# must not be flagged.
resource "azurerm_network_security_group" "denied_admin" {
  name                = "cloudtriage-lab-denied-admin"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule {
    name                       = "deny-ssh-from-internet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-ssh-from-anywhere"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# A Deny that covers only part of what the Allow opens: both ports stay exposed.
resource "azurerm_network_security_group" "partly_denied" {
  name                = "cloudtriage-lab-partly-denied"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule {
    name                       = "deny-ssh-to-one-address"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "Internet"
    destination_address_prefix = "10.0.0.4"
  }

  security_rule {
    name                       = "deny-rdp-from-one-source-port"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "1234"
    destination_port_range     = "3389"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-admin-from-anywhere"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["22", "3389"]
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

# The Deny covers the only address that the Allow opens: must not be flagged.
resource "azurerm_network_security_group" "covered" {
  name                = "cloudtriage-lab-covered"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule {
    name                       = "deny-ssh-to-subnet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "Internet"
    destination_address_prefix = "10.0.0.0/24"
  }

  security_rule {
    name                       = "allow-ssh-to-one-address"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "10.0.0.4"
  }
}

# --- What cloudtriage must report ----------------------------------------------

output "expected_findings" {
  description = "Finding ids that cloudtriage must report for this lab."
  value = [
    "azure-account-public-${local.subscription_id}-${azurerm_storage_account.public.name}",
    "azure-container-public-${local.subscription_id}-${azurerm_storage_account.public.name}-${azurerm_storage_container.public.name}",
    "azure-nsg-open-ssh-${local.subscription_id}-${azurerm_resource_group.lab.name}-${azurerm_network_security_group.open_admin.name}",
    "azure-nsg-open-rdp-${local.subscription_id}-${azurerm_resource_group.lab.name}-${azurerm_network_security_group.open_admin.name}",
    "azure-nsg-open-ssh-${local.subscription_id}-${azurerm_resource_group.lab.name}-${azurerm_network_security_group.partly_denied.name}",
    "azure-nsg-open-rdp-${local.subscription_id}-${azurerm_resource_group.lab.name}-${azurerm_network_security_group.partly_denied.name}",
  ]
}

output "lab_resources" {
  description = "Every lab resource: a finding that names one and is not expected is a false positive."
  value = [
    azurerm_storage_account.public.name,
    azurerm_storage_account.private.name,
    azurerm_network_security_group.open_admin.name,
    azurerm_network_security_group.denied_admin.name,
    azurerm_network_security_group.partly_denied.name,
    azurerm_network_security_group.covered.name,
  ]
}
