# Reproducible Packer build for a host-exact SIP-on Tart base from an IPSW.
#
# This path exists for APPLEWORM refreshes where no host-exact guest-agent registry
# image is available. It completes Setup Assistant, installs the Tart Guest
# Agent without depending on Packer SSH, and leaves the Recovery partition intact
# so the paired SIP-off base can be derived with scripts/tart-sipoff-recovery.pkr.hcl.

packer {
  required_plugins {
    tart = {
      version = ">= 1.16.0"
      source  = "github.com/cirruslabs/tart"
    }
  }
}

variable "host_version" {
  type = string
}

variable "host_build" {
  type = string
}

variable "ipsw_path" {
  type = string
}

variable "vm_name" {
  type = string
}

variable "admin_user" {
  type    = string
  default = "admin"
}

variable "admin_password" {
  type    = string
  default = "admin"
}

variable "setup_country" {
  type    = string
  default = "Belgium"
}

variable "disk_size_gb" {
  type    = number
  default = 100
}

variable "bootstrap_script_base64" {
  type      = string
  sensitive = true
}

variable "setup_has_appearance_pane" {
  type    = bool
  default = true
}

locals {
  setup_assistant_appearance_steps = var.setup_has_appearance_pane ? [
    "<wait10s><wait 'Choose Your Look'><click 'Continue'>",
  ] : []
}

source "tart-cli" "sipon" {
  from_ipsw    = var.ipsw_path
  vm_name      = var.vm_name
  cpu_count    = 4
  memory_gb    = 8
  disk_size_gb = var.disk_size_gb
  display      = "1200x800"
  headless     = true
  communicator = "none"

  http_content = {
    "/appleworm-tart-guest-bootstrap.sh" = base64decode(var.bootstrap_script_base64)
  }

  boot_command = concat([
    "<wait120s><spacebar>",
    "<wait30s>italiano<esc>english<enter>",
    "<wait60s><wait '${var.setup_country}'><click '${var.setup_country}'>",
    "<wait10s><click 'Continue'>",
    "<wait10s><wait 'Transfer Your Data to This Mac'><click 'Set up as new'>",
    "<wait10s><click '^Continue$'>",
    "<wait10s><wait 'Input Sources'><click '^Continue$'>",
    "<wait10s><wait 'Written and Spoken Languages'><click '^Continue$'>",
    "<wait10s><wait 'Data & Privacy'><click '^Continue$'>",
    "<wait30s><wait 'Create a Mac Account'><click 'Full Name'>Managed via Tart<tab>${var.admin_user}<tab>${var.admin_password}<tab>${var.admin_password}",
    "<wait10s><click 'Continue'>",
    "<wait60s><click 'Other Sign-In Options'>",
    "<wait10s><click 'Sign In Later in Settings'>",
    "<wait10s><enter>",
    "<wait20s><click '^Agree$'>",
    "<wait10s><wait 'I have read and agree to the'><click '^Agree$'>",
    "<wait10s><click 'Adult'>",
    "<wait10s><click 'Continue'>",
  ], local.setup_assistant_appearance_steps, [
    "<wait30s><wait 'Location Services'><click '^Use Location Services$'>",
    "<wait10s><wait 'Analytics'><click '^Continue$'>",
    "<wait10s><wait 'Screen Time'><click '^Set Up Later$'>",
    "<wait60s><wait 'Siri'><click '^Set Up Later$'>",
    "<wait60s><wait 'FileVault'><click '^Not Now$'>",
    "<wait10s><wait 'without FileVault'><click '^Continue$'>",
    "<wait10s><wait 'Update Mac Automatically'><click '^Only Download Automatically$'>",
    "<wait10s><wait 'Liquid Glass'><click '^Continue$'>",
    "<wait60s><wait 'Get Started'><click '^Get Started$'><wait5s><enter>",
    "<wait60s><wait 'Finder'>",
    "<wait10s><esc><wait2s><leftShiftOn><leftCommandOn>u<leftCommandOff><leftShiftOff><wait10s>Terminal<wait3s><leftCommandOn>o<leftCommandOff>",
    "<wait20s><wait 'Shell'>",
    "<wait10s><wait10s>defaults write NSGlobalDomain AppleKeyboardUIMode -int 3<enter>",
    "<wait10s>clear; curl -fsSL http://{{ .HTTPIP }}:{{ .HTTPPort }}/appleworm-tart-guest-bootstrap.sh -o /tmp/appleworm-tart-guest-bootstrap.sh && bash /tmp/appleworm-tart-guest-bootstrap.sh ${var.host_version} ${var.host_build} ${var.admin_user} ${var.admin_password} && printf '%s%s%s%s\\n' APPLEWORM_ TART_ BOOTSTRAP_ DONE<enter>",
    "<wait480s><wait 'APPLEWORM_TART_BOOTSTRAP_DONE'>sudo -n launchctl reboot halt<enter><wait180s>",
  ])

  create_grace_time  = "30s"
  recovery_partition = "keep"
}

build {
  sources = ["source.tart-cli.sipon"]
}
