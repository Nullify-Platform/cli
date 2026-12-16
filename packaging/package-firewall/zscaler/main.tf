terraform {
  required_version = ">= 1.5"
  required_providers {
    zia = {
      source  = "zscaler/zia"
      version = ">= 4.8.14, < 5.0.0"
    }
  }
}

variable "gateway_host" {
  description = "The exact tenant package gateway DNS name from enrollment."
  type        = string
  nullable    = false
  validation {
    condition     = length(var.gateway_host) <= 253 && can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", var.gateway_host))
    error_message = "Use a lower-case gateway DNS name without credentials, wildcards, path or port."
  }
}

variable "pilot_device_group_id" {
  description = "ZIA Client Connector device group for the isolated package pilot."
  type        = number
  nullable    = false
  validation {
    condition     = var.pilot_device_group_id > 0 && floor(var.pilot_device_group_id) == var.pilot_device_group_id
    error_message = "An explicit positive device group ID is required."
  }
}

variable "https_service_id" {
  description = "The reviewed ZIA network service ID for HTTPS over TCP 443."
  type        = number
  nullable    = false
  validation {
    condition     = var.https_service_id > 0 && floor(var.https_service_id) == var.https_service_id
    error_message = "An explicit positive service ID is required."
  }
}

variable "first_order" {
  description = "First of three contiguous rules after approved infrastructure rules and before any broad allow."
  type        = number
  nullable    = false
  validation {
    condition     = var.first_order >= 1 && floor(var.first_order) == var.first_order
    error_message = "Use a positive whole rule number."
  }
}

variable "enable_pilot" {
  description = "Enable only after the scoped policy and control-plane exceptions have been reviewed."
  type        = bool
  default     = false
  nullable    = false
}

locals {
  blocked = compact(split("\n", trimspace(file("${path.module}/blocked-hosts.txt"))))
  state   = var.enable_pilot ? "ENABLED" : "DISABLED"
}

resource "zia_firewall_filtering_rule" "direct_registries" {
  name                = "Nullify pilot block direct registries"
  order               = var.first_order
  state               = local.state
  action              = "BLOCK_RESET"
  enable_full_logging = true
  is_eun_enabled      = false
  dest_addresses      = local.blocked
  device_groups {
    id = [var.pilot_device_group_id]
  }
}

resource "zia_firewall_filtering_rule" "tenant_gateway" {
  name                = "Nullify pilot package gateway HTTPS"
  order               = var.first_order + 1
  state               = local.state
  action              = "ALLOW"
  enable_full_logging = true
  dest_addresses      = [var.gateway_host]
  device_groups {
    id = [var.pilot_device_group_id]
  }
  nw_services {
    id = [var.https_service_id]
  }
  lifecycle {
    precondition {
      condition     = !contains(local.blocked, var.gateway_host)
      error_message = "The enrolled gateway must be distinct from every denied host."
    }
  }
}

resource "zia_firewall_filtering_rule" "other_egress" {
  name                = "Nullify pilot block other egress"
  order               = var.first_order + 2
  state               = local.state
  action              = "BLOCK_RESET"
  enable_full_logging = true
  is_eun_enabled      = false
  device_groups {
    id = [var.pilot_device_group_id]
  }
}

variable "first_url_order" {
  description = "First of two URL filtering rules after approved infrastructure and before any broad allow."
  type        = number
  nullable    = false
  validation {
    condition     = var.first_url_order >= 1 && floor(var.first_url_order) == var.first_url_order
    error_message = "Use a positive whole URL rule number."
  }
}

resource "zia_url_categories" "tenant_gateway" {
  configured_name     = "Nullify pilot package gateway"
  super_category      = "USER_DEFINED"
  custom_category     = true
  type                = "URL_CATEGORY"
  db_categorized_urls = [var.gateway_host]
}

resource "zia_url_filtering_rules" "tenant_gateway" {
  name           = "Nullify pilot allow gateway HTTPS"
  order          = var.first_url_order
  state          = local.state
  action         = "ALLOW"
  protocols      = ["HTTPS_RULE"]
  url_categories = [zia_url_categories.tenant_gateway.id]
  device_groups {
    id = [var.pilot_device_group_id]
  }
}

resource "zia_url_filtering_rules" "deny_other_web" {
  name           = "Nullify pilot block other web traffic"
  order          = var.first_url_order + 1
  state          = local.state
  action         = "BLOCK"
  protocols      = ["ANY_RULE"]
  url_categories = ["ANY"]
  device_groups {
    id = [var.pilot_device_group_id]
  }
}
