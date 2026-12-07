#!/bin/bash
# Prepare the shared Tart lock parent for the unprivileged VM owner.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <lock-root> <owner-user>" >&2
  exit 2
fi

LOCKROOT="$1"
OWNER_USER="$2"
OWNER_GROUP="$(id -gn "$OWNER_USER")"

case "$LOCKROOT" in
  /tmp/*) ;;
  *)
    echo "refusing Tart lock root outside /tmp: $LOCKROOT" >&2
    exit 2
    ;;
esac

if [ -L "$LOCKROOT" ]; then
  echo "refusing symlink Tart lock root: $LOCKROOT" >&2
  exit 2
fi

install -d -o "$OWNER_USER" -g "$OWNER_GROUP" -m 0700 "$LOCKROOT"
