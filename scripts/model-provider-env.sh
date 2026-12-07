#!/bin/zsh

# Shared cloud-model credentials and model defaults for APPLEWORM launchers. Keys are
# loaded only from the process environment or user-home secret files, never the
# repository. Provider endpoints remain pinned in their provider modules.
typeset -g _APPLEWORM_MODEL_PROVIDER_ENV_DIR="${${(%):-%N}:A:h}"

appleworm_load_cloud_model_env() {
  if [[ -z "${APPLEWORM_K3_API_KEY:-}" && -r "$HOME/.appleworm_k3_key" ]]; then
    export APPLEWORM_K3_API_KEY="$(tr -d '[:space:]' < "$HOME/.appleworm_k3_key")"
  fi
  local provider_catalog="$_APPLEWORM_MODEL_PROVIDER_ENV_DIR/../config/model-providers.json"
  export APPLEWORM_VENICE_LIGHT_MODEL="$(/usr/bin/plutil -extract venice.models.light raw -o - "$provider_catalog")" || return 1
  export APPLEWORM_VENICE_HEAVY_MODEL="$(/usr/bin/plutil -extract venice.models.heavy raw -o - "$provider_catalog")" || return 1
  export APPLEWORM_VENICE_EXTRA_HEAVY_MODEL="$(/usr/bin/plutil -extract 'venice.models.extra-heavy' raw -o - "$provider_catalog")" || return 1
  export APPLEWORM_VENICE_SCRUBBED_CHAIN="${APPLEWORM_VENICE_SCRUBBED_CHAIN:-1}"
  export APPLEWORM_VENICE_DISABLED="${APPLEWORM_VENICE_DISABLED:-1}"
}
