// Package learning is the daemon's EXPERIENTIAL, compounding, outcome-driven
// memory: an append-only reward ledger (what paid off), a (surface,strategy)
// bandit table (what works), and an evolving crasher corpus (mutate from known-
// interesting inputs). It is the POSITIVE counterpart to package huntstrategy,
// whose coverage ledger records only what was TRIED (walls) and whose corpus is
// static, read-only prior research. Together they let a hunt get smarter run over
// run instead of restarting from a hardcoded list every time.
package learning

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

var (
	rootMu       sync.RWMutex
	dataRoot     = "data/learning"
	leadWorkRoot = "work/leads"
)

// SetDataRoot overrides the on-disk storage root. Used by tests; the daemon keeps
// the default relative path (resolved against its working directory like the rest
// of data/).
func SetDataRoot(d string) {
	rootMu.Lock()
	defer rootMu.Unlock()
	dataRoot = d
	if d == defaultDataRoot {
		leadWorkRoot = "work/leads"
	} else {
		leadWorkRoot = filepath.Join(filepath.Dir(d), "work", "leads")
	}
}

// DataRoot returns the on-disk storage root. Queue producers outside the
// learning package use this to keep side ledgers aligned with APPLEWORM_LEARNING_DIR.
func DataRoot() string {
	rootMu.RLock()
	defer rootMu.RUnlock()
	return dataRoot
}

// SetLeadWorkRoot overrides the lead workspace root. Used by tests; the
// runtime default is work/leads relative to the APPLEWORM checkout.
func SetLeadWorkRoot(d string) {
	rootMu.Lock()
	defer rootMu.Unlock()
	leadWorkRoot = d
}

// defaultDataRoot is the sentinel value of dataRoot: "nobody called SetDataRoot
// and APPLEWORM_LEARNING_DIR is unset". While the root still holds this sentinel the
// store ANCHORS itself to the APPLEWORM checkout instead of resolving "data/learning"
// against the process working directory.
//
// Why: dataRoot was a CWD-relative path, so any appleworm-mem invocation from a
// subdirectory silently forked a private, empty learning store. It did not error
// — it created <cwd>/data/learning and reported success — so the row was written
// somewhere no reader ever looks. Observed on the live tree: a real
// `printuitool-agent-unauth-xpc-appsandbox-reach` action stranded under
// submissions/1787841058-*/data/learning/, a smbfs-xsym action under
// work/leads/*/evidence/data/learning/ (a tree that is reaped on lease release),
// and a full shadow store (outcomes.jsonl, escalations.json, leases.json) under
// work/leads/*/tmp/data/learning/. The user-visible symptom is the filed defect
// "feedback observation: -id <printed-id> has no matching action": the action
// went to the shadow ledger, the observation looked in the real one. Forked
// leases.json is worse than lost telemetry — it voids the concurrency guard.
const defaultDataRoot = "data/learning"

var (
	resolvedRootOnce sync.Once
	resolvedRoot     string
)

// anchoredDataRoot resolves the sentinel default to the checkout's data/learning.
// Resolution order, first hit wins:
//
//  1. running under `go test` -> keep the CWD-relative sentinel. Package tests
//     chdir into t.TempDir(); anchoring them to the checkout would let a test
//     clobber the LIVE ledger, which is strictly worse than today's behaviour.
//  2. ./data/learning exists -> use it. This is the repo-root fast path and keeps
//     the resolution byte-identical to the old behaviour for every normal call.
//  3. walk up from the working directory for an APPLEWORM checkout marker.
//  4. derive the checkout from the running executable (bin/appleworm-mem -> ..), which
//     is the only signal left when CWD is outside the checkout entirely.
//  5. give up and return the sentinel unchanged.
func anchoredDataRoot() string {
	if testing.Testing() {
		return defaultDataRoot
	}
	if st, err := os.Stat(defaultDataRoot); err == nil && st.IsDir() {
		return defaultDataRoot
	}
	if wd, err := os.Getwd(); err == nil {
		if r := findCheckoutRoot(wd); r != "" {
			return filepath.Join(r, defaultDataRoot)
		}
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err := filepath.EvalSymlinks(exe); err == nil {
			if r := findCheckoutRoot(filepath.Dir(exe)); r != "" {
				return filepath.Join(r, defaultDataRoot)
			}
		}
	}
	return defaultDataRoot
}

// findCheckoutRoot walks up from dir and returns the first directory that looks
// like THIS module's checkout. The identity test is derived, not hardcoded: the
// module path baked into the running binary must equal the module line of the
// candidate go.mod, and the candidate must already carry a data/learning store.
// Stop at the nearest module boundary, including foreign modules and APPLEWORM
// modules without a store, so they cannot capture an outer checkout's ledger.
func findCheckoutRoot(dir string) string {
	want := mainModulePath()
	if want == "" {
		return ""
	}
	for cur := filepath.Clean(dir); ; {
		if module := goModModulePath(filepath.Join(cur, "go.mod")); module != "" {
			if module == want {
				if st, err := os.Stat(filepath.Join(cur, defaultDataRoot)); err == nil && st.IsDir() {
					return cur
				}
			}
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func mainModulePath() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info == nil {
		return ""
	}
	return strings.TrimSpace(info.Main.Path)
}

func goModModulePath(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "module"); ok {
			rest = strings.TrimSpace(rest)
			if rest != line {
				return strings.TrimSpace(strings.Trim(rest, "\""))
			}
		}
	}
	return ""
}

func root() string {
	rootMu.RLock()
	current := dataRoot
	rootMu.RUnlock()
	if current != defaultDataRoot {
		return current
	}
	resolvedRootOnce.Do(func() { resolvedRoot = anchoredDataRoot() })
	return resolvedRoot
}

func dataPath(elem ...string) string {
	return filepath.Join(append([]string{root()}, elem...)...)
}

// LeadWorkRoot returns the on-disk root for lead workspaces (default work/leads).
// Exported so queue producers can enumerate manifests without duplicating the path logic.
func LeadWorkRoot() string {
	return leadRoot()
}

func leadRoot() string {
	if d := strings.TrimSpace(os.Getenv("APPLEWORM_LEAD_WORK_ROOT")); d != "" {
		return d
	}
	rootMu.RLock()
	defer rootMu.RUnlock()
	return leadWorkRoot
}

func leadWorkPath(elem ...string) string {
	return filepath.Join(append([]string{leadRoot()}, elem...)...)
}
