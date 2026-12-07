#!/bin/bash
# Backward-compatibility wrapper for the unified variant-kernel-stage.sh.
set -u
exec /bin/bash "$(cd "$(dirname "$0")" && pwd)/variant-kernel-stage.sh" --platform macos "$@"
