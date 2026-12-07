# Shared readiness predicate for the appleworm-mem CLI binary. Sourced (not executed) so every
# call site reaches the same judgement — a hand-copied `[[ -x ... ]]` in another script is a
# parallel copy that drifts.
#
# Why size matters: `[[ -x f ]]` is TRUE for a zero-byte file, whose exec then fails ENOEXEC.
# scripts/deploy-m2.sh historically built in place (`go build -o bin/appleworm-mem`), which
# truncates the target the moment the compiler starts; an interrupted build (usage cap,
# wedge-watchdog, disk pause) left bin/appleworm-mem 0 bytes on 2026-10-27, the launcher's `-x`
# gate waved it through, and the hunter crash-looped on `spawnSync ... bin/appleworm-mem ENOEXEC`
# 38 times — while launchd being loaded plus a hunt.log kept warm by the crash loop itself
# made doctor report it "self-healing". The predicate is exec-usability, so it also requires -s.
#
# Why a real EXEC (not just stat): a POISONED vnode passes every stat check above — regular,
# non-empty, +x — yet the kernel SIGKILLs the exec (AMFI `load code signature error 2`, exit
# 137, instant). Stat-only readiness then reports READY forever, the launcher's self-heal never
# fires, and every appleworm-mem shell-out dies while `codesign -v` still PASSES (2026-10-28: 31
# .ips crashers 08:13-08:18 = ~5 min silent total outage). The probe is bounded and lock-free:
# `ignored-list` hits commandPressureMode's default (no pressure lock) and returns in ~11ms.
appleworm_mem_bin_ready() {
  local p="${1:-}"
  [[ -n "$p" && -f "$p" && -x "$p" && -s "$p" ]] || return 1
  local rc=1
  if command -v timeout >/dev/null 2>&1; then
    timeout 10 "$p" ignored-list >/dev/null 2>&1; rc=$?
  else
    "$p" ignored-list >/dev/null 2>&1; rc=$?
  fi
  # 0 = ignored-list ran; 2 = usage path. Anything else is an exec failure:
  # 137 SIGKILL (poisoned vnode), 126/127 ENOEXEC, 124 timeout/hang, 134/139 a crash.
  (( rc == 0 || rc == 2 ))
}
