# Reproducible Packer build for a host-exact SIP-off Tart base.
#
# Usage:
#   HOST_VERSION=$(sw_vers -productVersion)
#   HOST_BUILD=$(sw_vers -buildVersion)
#   packer build -var "host_version=$HOST_VERSION" -var "host_build=$HOST_BUILD" \
#     scripts/tart-sipoff-recovery.pkr.hcl
#
# Prerequisites:
#   - A working host-exact SIP-on base named macos-<version>-<build lc>-sipon.
#   - packer + github.com/cirruslabs/tart plugin >= 1.12.0.
#   - Admin password on the SIP-on base is "admin" (APPLEWORM default).

packer {
  required_plugins {
    tart = {
      version = ">= 1.12.0"
      source  = "github.com/cirruslabs/tart"
    }
  }
}

variable "host_version" {
  type    = string
  default = "26.6"
}

variable "host_build" {
  type    = string
  default = "25G72"
}

variable "admin_user" {
  type    = string
  default = "admin"
}

variable "admin_password" {
  type    = string
  default = "admin"
}

variable "disk_size_gb" {
  type    = number
  default = 150
}

variable "vm_name" {
  type    = string
  default = ""
}

locals {
  build_lc        = lower(var.host_build)
  base_name       = "macos-${var.host_version}-${local.build_lc}-sipon"
  default_vm_name = "macos-${var.host_version}-${local.build_lc}-sipoff-candidate"
  vm_name         = var.vm_name != "" ? var.vm_name : local.default_vm_name
}

source "tart-cli" "sipoff" {
  vm_base_name = local.base_name
  vm_name      = local.vm_name
  recovery     = true
  headless     = true
  cpu_count    = 4
  memory_gb    = 8
  disk_size_gb = var.disk_size_gb
  communicator = "none"

  boot_command = [
    "<wait60s><right><right><enter>",
    "<wait15s><leftAltOn>T<leftAltOff>",
    "<wait10s>csrutil disable<enter>",
    "<wait10s>y<enter>",
    "<wait10s>${var.admin_user}<enter>",
    "<wait10s>${var.admin_password}<enter>",
    "<wait10s>halt<enter>"
  ]
}

build {
  sources = ["source.tart-cli.sipoff"]

  provisioner "shell-local" {
    inline = [
      "tart stop ${local.vm_name} --timeout 0 || true"
    ]
  }
}
