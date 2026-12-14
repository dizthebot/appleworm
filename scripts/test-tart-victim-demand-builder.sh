#!/bin/bash
# Regression tests for scripts/tart-victim-demand-builder.py (autonomous consumer of typed
# lab-base demand). Everything is faked: appleworm-mem (demand JSON), the stage script (records
# its argv, optionally writes a typed blocker), tart, df, and the AppleDB resolver. No real build,
# VM, or network is touched.
set -uo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUILDER="$HERE/tart-victim-demand-builder.py"
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAIL: $1 (want '$2' got '$3')"; fail=1; fi; }
contains() { case "$3" in *"$2"*) echo "ok: $1" ;; *) echo "FAIL: $1 (want substring '$2' in '$3')"; fail=1 ;; esac; }

setup() {
  T="$(mktemp -d)"
  mkdir -p "$T/root/config" "$T/root/data/intel" "$T/root/logs" "$T/root/work" "$T/bin" "$T/ipsw"
  printf 'resources:\n  min_free_gb_soft: 140\n  min_free_gb_hard: 80\n' > "$T/root/config/runtime.yaml"
  echo '[{"version":"26.6.1","build":"25G76"},{"version":"26.5.2","build":"25F84"},{"version":"27.2","build":"26B118"}]' > "$T/root/data/intel/macos_variant_targets.json"
  cat > "$T/mem" <<'M'
#!/bin/bash
[ "$1 $2 $3" = "lab-resources -base-demand -json" ] && { cat "$FAKE_DEMAND"; exit 0; }
exit 2
M
  cat > "$T/fake-victim-stage.sh" <<'M'
#!/bin/bash
if [ "$1" = "--busy-check" ]; then echo fake; exit "${FAKE_BUSY:-0}"; fi
echo "launch $*" >> "$FAKE_CALLS"
sleep "${FAKE_STAGE_SLEEP:-0}"
if [ -n "${FAKE_BLOCKER_CLASS:-}" ]; then
  b=""; while [ $# -gt 0 ]; do [ "$1" = "--build" ] && b="$2"; shift; done
  printf '{"class":"%s","reason":"fake","next_action":"fake next action","target_build":"%s","unix":%s}\n' \
    "$FAKE_BLOCKER_CLASS" "$b" "$(date +%s)" > "$APPLEWORM_ROOT/work/tart-cve-victim-stage.blocker.json"
fi
M
  cat > "$T/fake-resolver.py" <<'M'
import os, sys
open(os.environ["FAKE_RESOLVER_CALLS"], "a").write(" ".join(sys.argv[1:]) + "\n")
if os.environ.get("FAKE_RESOLVER_OK") == "1":
    print("27.9/%s\thttps://x\t" % sys.argv[sys.argv.index("--build") + 1]); sys.exit(0)
sys.exit(3)
M
  cat > "$T/bin/tart" <<'M'
#!/bin/bash
echo "tart $*" >> "$FAKE_TART_CALLS"
[ "$1 $2" = "list --format" ] && { cat "$FAKE_TART_JSON"; exit 0; }
exit 9
M
  cat > "$T/bin/df" <<'M'
#!/bin/bash
echo "Filesystem 1G-blocks Used Available Capacity iused ifree %iused Mounted"
echo "/dev/x 926 700 ${FAKE_DF_FREE:-300} 70% 1 1 0% /System/Volumes/Data"
M
  chmod +x "$T/mem" "$T/fake-victim-stage.sh" "$T/bin/tart" "$T/bin/df"
  export APPLEWORM_ROOT="$T/root" APPLEWORM_MEM_BIN="$T/mem" APPLEWORM_TART_VICTIM_STAGE="$T/fake-victim-stage.sh"
  export APPLEWORM_APPLEDB_RESOLVER="$T/fake-resolver.py" APPLEWORM_MACOS_IPSW_ROOT="$T/ipsw"
  export APPLEWORM_MACOS_VARIANT_TARGETS="$T/root/data/intel/macos_variant_targets.json"
  export FAKE_DEMAND="$T/demand.json" FAKE_CALLS="$T/calls" FAKE_TART_CALLS="$T/tart-calls" FAKE_TART_JSON="$T/tart.json"
  export FAKE_RESOLVER_CALLS="$T/resolver-calls" FAKE_DF_FREE=300 FAKE_BUSY=0
  unset FAKE_BLOCKER_CLASS FAKE_RESOLVER_OK APPLEWORM_TART_VICTIM_DEMAND_NOW FAKE_STAGE_SLEEP
  : > "$T/calls"; : > "$T/tart-calls"; : > "$T/resolver-calls"
  echo '[]' > "$T/tart.json"
  PATH="$T/bin:$PATH"
  demand 25G76:9 26B118:3
}
# demand BUILD:LEADS ... -> typed rows
demand() {
  python3 - "$FAKE_DEMAND" "$@" <<'P'
import json, sys
rows = []
for spec in sys.argv[2:]:
    b, n = spec.split(":")
    rows.append({"build": b, "leads": ["lead-%s-%d" % (b, i) for i in range(int(n))], "lead_count": int(n), "rows": int(n), "latest_unix": 1, "typed": True})
json.dump(rows, open(sys.argv[1], "w"))
P
}
teardown() { rm -rf "$T"; }
run_builder() { python3 "$BUILDER" "$@" 2>&1; }
logtail() { tail -1 "$T/root/logs/tart-victim-demand-builder.log" 2>/dev/null; }
ncalls() { grep -c '^launch' "$T/calls" 2>/dev/null || true; }
state_field() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); b=d["builds"].get(sys.argv[2],{}); print(b.get(sys.argv[3],""))' "$T/root/data/tart_victim_demand_state.json" "$1" "$2"; }
wait_calls() { for _ in $(seq 1 50); do [ "$(ncalls)" -ge "$1" ] && return 0; sleep 0.1; done; return 1; }
wait_dead() { for _ in $(seq 1 80); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }

# 1. launches the highest-ranked macOS row, detached (outlives the invoking process), with the manifest version
setup
FAKE_STAGE_SLEEP=3 run_builder >/dev/null
wait_calls 1
contains "top-ranked row (most leads) is launched with manifest version" "launch --version 26.6.1 --build 25G76" "$(cat "$T/calls")"
contains "LAUNCH is the typed log verb" "LAUNCH build=25G76" "$(logtail)"
pid="$(state_field 25G76 pid)"
kill -0 "$pid" 2>/dev/null && alive=yes || alive=no
check "stage child outlives the builder invocation" "yes" "$alive"
# 2. in-flight child blocks a second launch (own state), at most one launch per invocation
out="$(FAKE_STAGE_SLEEP=3 run_builder)"
contains "in-flight build is busy" "SKIP reason=in-flight" "$out"
check "still exactly one launch" "1" "$(ncalls)"
wait_dead "$pid"
teardown

# 2b. several eligible rows: one launch per invocation
setup
demand 25G76:9 26B118:3 25F84:2
run_builder >/dev/null; wait_calls 1; sleep 0.5
check "at most one launch per invocation" "1" "$(ncalls)"
teardown

# 3. each global gate blocks a launch with a typed reason
setup
out="$(FAKE_BUSY=10 run_builder)"
contains "stage/refresh in-flight lock blocks" "SKIP reason=stage-or-refresh-in-flight" "$out"
out="$(FAKE_BUSY=11 run_builder)"
contains "verify-vm waiter marker blocks" "SKIP reason=verify-vm-waiter" "$out"
echo '[{"Name":"a","State":"running"},{"Name":"b","State":"running"},{"Name":"c","State":"stopped"}]' > "$T/tart.json"
out="$(run_builder)"
contains "2 running VMs blocks" "SKIP reason=vm-slots-full" "$out"
echo '[{"Name":"a","State":"running"}]' > "$T/tart.json"
FAKE_DF_FREE=100 out="$(run_builder)"
contains "free disk below the runtime.yaml soft floor blocks (IPSW not staged)" "SKIP reason=disk-floor" "$out"
sleep 0.3
check "no gate let a launch through" "0" "$(ncalls)"
# one running VM + staged IPSW + free between hard and soft floor -> allowed (hard floor applies)
: > "$T/ipsw/UniversalMac_26.6.1_25G76_Restore.ipsw"
FAKE_DF_FREE=100 run_builder >/dev/null; wait_calls 1
check "one other VM and staged IPSW above the hard floor launches" "1" "$(ncalls)"
teardown

# 4. transient blocker: BACKOFF, no relaunch inside the window, retry after it
setup
demand 25G76:9
FAKE_BLOCKER_CLASS=victim-sipon-vnc-stall run_builder >/dev/null
wait_calls 1; wait_dead "$(state_field 25G76 pid)"
out="$(run_builder)"
contains "transient blocker logs BACKOFF" "BACKOFF build=25G76 blocker_class=victim-sipon-vnc-stall" "$out"
contains "backoff window suppresses the retry" "SKIP reason=backoff" "$out"
check "no relaunch inside backoff" "1" "$(ncalls)"
APPLEWORM_TART_VICTIM_DEMAND_NOW=$(( $(date +%s) + 1900 )) FAKE_BLOCKER_CLASS= run_builder >/dev/null
wait_calls 2
check "retry after backoff" "2" "$(ncalls)"
teardown

# 5. durable blocker: OPERATOR_GATED with the blocker next_action, never relaunched, falls to the next row, --reset re-arms
setup
FAKE_BLOCKER_CLASS=victim-sipon-packer-failed run_builder >/dev/null
wait_calls 1; wait_dead "$(state_field 25G76 pid)"
out="$(FAKE_BLOCKER_CLASS= run_builder)"
contains "durable blocker is operator-gated" "OPERATOR_GATED build=25G76 blocker_class=victim-sipon-packer-failed" "$out"
contains "operator gate carries the blocker next_action" "next_action=fake next action" "$out"
wait_calls 2
contains "gated build is skipped, next row launches" "--build 26B118" "$(tail -1 "$T/calls")"
demand 25G76:9
out="$(APPLEWORM_TART_VICTIM_DEMAND_NOW=$(( $(date +%s) + 999999 )) run_builder)"
contains "operator-gated build is never retried automatically" "SKIP reason=operator-gated" "$out"
n="$(ncalls)"; sleep 0.3
check "no relaunch of gated build" "$n" "$(ncalls)"
run_builder --reset 25G76 >/dev/null
FAKE_BLOCKER_CLASS= run_builder >/dev/null; wait_calls $((n + 1))
check "--reset re-arms the build" "$((n + 1))" "$(ncalls)"
teardown

# 5b. setup-screen-drift blocker: gated like a durable one, but re-armed automatically once the Packer template changes
setup
mkdir -p "$T/root/scripts"; echo 'template v1' > "$T/root/scripts/tart-sipon-ipsw.pkr.hcl"
sha1="$(shasum -a 256 "$T/root/scripts/tart-sipon-ipsw.pkr.hcl" | cut -d' ' -f1)"
demand 25G76:9
FAKE_BLOCKER_CLASS=victim-sipon-setup-screen-drift run_builder >/dev/null
wait_calls 1; wait_dead "$(state_field 25G76 pid)"
out="$(FAKE_BLOCKER_CLASS= run_builder)"
contains "drift blocker is operator-gated" "OPERATOR_GATED build=25G76 blocker_class=victim-sipon-setup-screen-drift" "$out"
check "failure records the template sha256" "$sha1" "$(state_field 25G76 template_sha256)"
out="$(run_builder)"
contains "unchanged template does not re-arm" "SKIP reason=operator-gated" "$out"
case "$out" in *REARM*) echo "FAIL: unchanged template re-armed"; fail=1 ;; esac
check "no relaunch with unchanged template" "1" "$(ncalls)"
echo 'template v2 (new flow)' > "$T/root/scripts/tart-sipon-ipsw.pkr.hcl"
out="$(FAKE_BLOCKER_CLASS= run_builder)"
contains "changed template re-arms the drift build" "REARM build=25G76 reason=template-changed" "$out"
wait_calls 2
contains "re-armed build relaunches" "--build 25G76" "$(tail -1 "$T/calls")"
teardown

# 5c. unreadable template never re-arms; a durable (non-drift) gate never re-arms on template change
setup
mkdir -p "$T/root/scripts"; echo 'template v1' > "$T/root/scripts/tart-sipon-ipsw.pkr.hcl"
demand 25G76:9
FAKE_BLOCKER_CLASS=victim-sipon-setup-screen-drift run_builder >/dev/null
wait_calls 1; wait_dead "$(state_field 25G76 pid)"
FAKE_BLOCKER_CLASS= run_builder >/dev/null
mv "$T/root/scripts/tart-sipon-ipsw.pkr.hcl" "$T/root/scripts/tart-sipon-ipsw.pkr.hcl.gone"
out="$(FAKE_BLOCKER_CLASS= run_builder)"
case "$out" in *REARM*) echo "FAIL: unreadable template re-armed"; fail=1 ;; *) echo "ok: unreadable template never re-arms" ;; esac
teardown
setup
mkdir -p "$T/root/scripts"; echo 'template v1' > "$T/root/scripts/tart-sipon-ipsw.pkr.hcl"
demand 25G76:9
FAKE_BLOCKER_CLASS=victim-sipon-packer-failed run_builder >/dev/null
wait_calls 1; wait_dead "$(state_field 25G76 pid)"
FAKE_BLOCKER_CLASS= run_builder >/dev/null
echo 'template v2' > "$T/root/scripts/tart-sipon-ipsw.pkr.hcl"
out="$(FAKE_BLOCKER_CLASS= run_builder)"
case "$out" in *REARM*) echo "FAIL: non-drift durable gate re-armed"; fail=1 ;; *) echo "ok: non-drift durable gate is not re-armed by template changes" ;; esac
teardown

# 6. non-macOS and malformed typed rows are skipped with typed reasons
setup
python3 - "$FAKE_DEMAND" <<'P'
import json, sys
json.dump([
  {"build": "23A100", "platform": "ios", "leads": ["a"], "lead_count": 1, "typed": True},
  {"build": "27.2/26B118", "leads": ["b"], "lead_count": 1, "typed": True},
  {"build": "", "base": "SIP-off", "leads": ["c"], "lead_count": 1, "typed": True},
  {"build": "25G76", "platform": "macos", "leads": ["d"], "lead_count": 1, "typed": False},
], open(sys.argv[1], "w"))
P
out="$(run_builder)"
contains "no actionable row" "SKIP reason=no-demand" "$out"
contains "iOS row typed skip" "platform-not-macos:1" "$out"
contains "malformed build typed skip" "build-malformed:1" "$out"
contains "missing build typed skip" "build-missing:1" "$out"
contains "untyped row typed skip" "row-untyped:1" "$out"
check "nothing launched for non-macOS/malformed rows" "0" "$(ncalls)"
teardown

# 7. version missing from the manifest is resolved by AppleDB (once), failure is typed and cached
setup
demand 26C9999x:5
out="$(run_builder)"
contains "unresolvable version is a typed skip" "SKIP reason=version-unresolvable" "$out"
run_builder >/dev/null
check "failed resolve is cached (resolver called once)" "1" "$(wc -l < "$T/resolver-calls" | tr -d ' ')"
contains "resolver asked for the version by build only" "--build 26C9999x --resolve-version" "$(cat "$T/resolver-calls")"
FAKE_RESOLVER_OK=1 APPLEWORM_TART_VICTIM_DEMAND_NOW=$(( $(date +%s) + 99999 )) run_builder >/dev/null; wait_calls 1
contains "resolved version is passed to the stage script" "launch --version 27.9 --build 26C9999x" "$(cat "$T/calls")"
teardown

# 8. never deletes: the only tart verb used is `list`; the builder source names no delete verb
setup
run_builder >/dev/null; wait_calls 1
check "tart is only ever asked to list" "0" "$(grep -vc '^tart list ' "$T/tart-calls" || true)"
check "builder source contains no delete/rm/prune call" "0" "$(grep -E -c 'os\.(remove|unlink|rmdir)|shutil\.rmtree|"delete"|"rm"|"prune"' "$BUILDER" || true)"
teardown

exit $fail
