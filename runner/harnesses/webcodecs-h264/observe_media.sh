#!/bin/bash
set -euo pipefail

gpu_exe="/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/Contents/MacOS/com.apple.WebKit.GPU"
vt_exe="/System/Library/Frameworks/VideoToolbox.framework/Versions/A/XPCServices/VTDecoderXPCService.xpc/Contents/MacOS/VTDecoderXPCService"

[[ -x /bin/ps && -x "$gpu_exe" && -x "$vt_exe" ]] || exit 69

printf 'OBSERVER_GPU_FILTER=%s\n' "$gpu_exe"
printf 'OBSERVER_VT_FILTER=%s\n' "$vt_exe"

baseline_pids() {
    local target="$1"
    /bin/ps -axo pid=,comm= | awk -v t="$target" '$2==t {print $1}'
}

gpu_baseline=( $(baseline_pids "$gpu_exe") )
vt_baseline=( $(baseline_pids "$vt_exe") )
printf 'BASELINE_GPU_PIDS=%s\n' "${gpu_baseline[*]:-none}"
printf 'BASELINE_VT_PIDS=%s\n' "${vt_baseline[*]:-none}"

is_baseline() {
    local pid="$1"; shift
    local p
    for p in "$@"; do [[ "$p" == "$pid" ]] && return 0; done
    return 1
}

seen_gpu=""
seen_vt=""
for iteration in {1..300}; do
    while read -r victim_pid victim_comm; do
        if [[ "$victim_comm" == "$gpu_exe" && "$seen_gpu" != *":$victim_pid:"* ]]; then
            seen_gpu="${seen_gpu}:$victim_pid:"
            if is_baseline "$victim_pid" "${gpu_baseline[@]}"; then
                printf 'GPU_PROCESS_BASELINE iteration=%s pid=%s\n' "$iteration" "$victim_pid"
            else
                printf 'GPU_PROCESS_NEW iteration=%s pid=%s\n' "$iteration" "$victim_pid"
            fi
        fi
        if [[ "$victim_comm" == "$vt_exe" && "$seen_vt" != *":$victim_pid:"* ]]; then
            seen_vt="${seen_vt}:$victim_pid:"
            if is_baseline "$victim_pid" "${vt_baseline[@]}"; then
                printf 'VT_PROCESS_BASELINE iteration=%s pid=%s\n' "$iteration" "$victim_pid"
            else
                printf 'VT_PROCESS_NEW iteration=%s pid=%s\n' "$iteration" "$victim_pid"
            fi
        fi
    done < <(/bin/ps -axo pid=,comm=)
    sleep 0.1
done
