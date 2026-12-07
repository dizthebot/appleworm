#!/bin/zsh
set -euo pipefail

usage() {
  print -u2 -- "usage: $0 <dyld_shared_cache> <0x-address> <instruction-count>"
  exit 2
}

[[ $# -eq 3 ]] || usage
cache=$1
address=$2
count=$3

[[ -f "$cache" ]] || {
  print -u2 -- "ipsw-bounded-disass: cache is not a file: $cache"
  exit 2
}
[[ "$address" =~ '^0x[0-9A-Fa-f]+$' ]] || {
  print -u2 -- "ipsw-bounded-disass: address must be one hexadecimal value (not a quoted address/count tuple): $address"
  exit 2
}
[[ "$count" =~ '^[0-9]+$' && "$count" -ge 1 && "$count" -le 4096 ]] || {
  print -u2 -- "ipsw-bounded-disass: count must be an integer from 1 through 4096: $count"
  exit 2
}

if [[ -n "${APPLEWORM_IPSW_BIN:-}" ]]; then
  ipsw_bin=$APPLEWORM_IPSW_BIN
else
  ipsw_bin=$(command -v ipsw) || {
    print -u2 -- "ipsw-bounded-disass: ipsw is unavailable on PATH"
    exit 127
  }
fi
[[ -x "$ipsw_bin" ]] || {
  print -u2 -- "ipsw-bounded-disass: ipsw is not executable: $ipsw_bin"
  exit 127
}

exec "$ipsw_bin" dsc disass "$cache" --vaddr "$address" --count "$count"
