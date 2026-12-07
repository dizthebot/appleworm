#!/bin/bash
# Paired adversarial test for scripts/variant-refresh.sh COMPONENT_EXTRACT_PATTERN.
#
# Root cause this guards (overseer-source-request cluster scripts/variant-stage.sh[on-disk],
# 22 unfixed requests, oldest 32d): the component list used to be a hand-maintained
# COMPONENT-NAME allowlist, so every advisory component whose carrier is a non-cached
# Mach-O (app main executable, .appex, plug-in bundle, framework Support/Helpers tool)
# was structurally undiffable until somebody hand-added its path. The pattern must
# instead be a CARRIER-SHAPE rule set.
#
# MUST-MATCH  = the previously-undiffable carrier shapes (the failure repro).
# MUST-NOT    = the opposite edge: non-executable bundle payload must stay out, or
#               extraction volume explodes and the diff engine sees resource noise.
set -euo pipefail

cd "$(dirname "$0")/.." || exit 1

line="$(grep -m1 '^COMPONENT_EXTRACT_PATTERN=' scripts/variant-refresh.sh)"
if [ -z "$line" ]; then
  echo "FAIL: COMPONENT_EXTRACT_PATTERN not found in scripts/variant-refresh.sh" >&2
  exit 1
fi
eval "$line"

rc=0
must_match() {
  if printf '%s\n' "$1" | grep -qE "$COMPONENT_EXTRACT_PATTERN"; then
    echo "ok   match   $1"
  else
    echo "FAIL no-match $1" >&2
    rc=1
  fi
}
must_not_match() {
  if printf '%s\n' "$1" | grep -qE "$COMPONENT_EXTRACT_PATTERN"; then
    echo "FAIL matched  $1 (over-broad: non-executable payload would be staged)" >&2
    rc=1
  else
    echo "ok   reject  $1"
  fi
}

# --- failure repro: carrier shapes the per-component allowlist could never cover ---
# CVE-2026-43800 Siri: assistantd lives in a framework Support dir, not the dyld cache.
must_match '/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistantd'
must_match '/System/Library/PrivateFrameworks/SiriInference.framework/Versions/A/Helpers/siriinferenced'
# App main executables are demand-scoped through appleworm-mem variant-demand-app-bundles,
# not admitted by the broad component carrier regex.
must_not_match '/System/Applications/Siri.app/Contents/MacOS/Siri'
must_not_match '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'
# App extensions and plug-in bundles (Assistant plugins, QuickLook, Spotlight importers).
must_match '/System/Library/ExtensionKit/Extensions/Foo.appex/Contents/MacOS/Foo'
must_match '/System/Library/Assistant/Plugins/Weather.bundle/Contents/MacOS/Weather'
must_match '/System/Library/QuickLook/Security.qlgenerator/Contents/MacOS/Security'
must_match '/System/Library/Spotlight/RichText.mdimporter/Contents/MacOS/RichText'
# /usr/bin carriers (CoreSymbolication consumers: symbols, atos).
must_match '/usr/bin/symbols'
# Framework-root daemon carriers (ATS/fontd, apsd, parsecd) -- 114 files, 0.10 GB measured.
must_match '/System/Library/PrivateFrameworks/FontServices.framework/fontd'
must_match '/System/Library/PrivateFrameworks/ApplePushService.framework/apsd'

# --- regression edge: everything the old pattern already staged must still match ---
must_match '/usr/libexec/backgroundassets.user'
must_match '/usr/sbin/cupsd'
must_match '/usr/local/bin/container'
must_match '/System/Library/PrivateFrameworks/PrintKit.framework/Versions/A/PrintKit'
must_match '/System/Library/Frameworks/CoreAudio.framework/Versions/A/XPCServices/com.apple.audio.xpc/Contents/MacOS/helper'
must_match '/System/Library/Components/AudioCodecs.component/Contents/MacOS/AudioCodecs'
must_match '/System/Library/Sandbox/Profiles/application.sb'

# --- opposite edge: non-executable payload must stay out ---
must_not_match '/System/Applications/Siri.app/Contents/Resources/AppIcon.icns'
must_not_match '/System/Applications/Siri.app/Contents/Info.plist'
must_not_match '/System/Applications/Journal.app/Contents/PlugIns/JournalWidgets.appex/Contents/MacOS/JournalWidgets'
must_not_match '/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Resources/Localizable.strings'
must_not_match '/System/Library/ExtensionKit/Extensions/Foo.appex/Contents/Resources/big.car'
must_not_match '/System/Library/Assistant/Plugins/Weather.bundle/Contents/Resources/model.mlmodelc'
must_not_match '/System/Library/CoreServices/Finder.app/Contents/MacOS/sub/dir/deep'
must_not_match '/usr/bin/nested/tool'
must_not_match '/usr/share/icu/icudt.dat'
must_not_match '/System/Library/PrivateFrameworks/FontServices.framework/Resources/fonts.plist'

# --- guard: per-side disk floor must be re-checked before each ipsw extract ---
# The carrier-shape pattern raised component staging from ~0.14 GB to ~3.6 GB per
# side, so the once-per-pass floor at the bottom of the script is no longer enough.
extract_body="$(awk '/^extract_component_trees\(\) \{/,/^\}/' scripts/variant-refresh.sh)"
if printf '%s\n' "$extract_body" | grep -q 'MIN_FREE_DISK_GB'; then
  echo "ok   guard   extract_component_trees re-checks MIN_FREE_DISK_GB"
else
  echo "FAIL guard   extract_component_trees does not re-check the disk floor per side" >&2
  rc=1
fi
if printf '%s\n' "$extract_body" | grep -qE 'lt[[:space:]]+[0-9]+' ; then
  echo "FAIL guard   extract_component_trees compares against a hardcoded GB number" >&2
  rc=1
else
  echo "ok   guard   disk floor is derived from MIN_FREE_DISK_GB, not hardcoded"
fi

if [ "$rc" -ne 0 ]; then
  echo "COMPONENT_EXTRACT_PATTERN test FAILED" >&2
  exit 1
fi
echo "COMPONENT_EXTRACT_PATTERN test PASSED"
