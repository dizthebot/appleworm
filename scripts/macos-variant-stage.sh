#!/bin/bash
# Backward-compatibility wrapper for the unified variant-stage.sh.
set -u
bash "$(cd "$(dirname "$0")" && pwd)/variant-stage.sh" --platform macos "$@"
