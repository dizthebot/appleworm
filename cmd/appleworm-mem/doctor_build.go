package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"
)

var doctorBinarySourcePaths = []string{
	"cmd/appleworm-mem",
	"internal",
	"go.mod",
	"go.sum",
	// `go build -o bin/appleworm-mem ./cmd/appleworm-mem` does NOT compile *_test.go files or
	// testdata/ fixtures into the shipped binary, so a commit that touches only those
	// must not bump the build-relevant source revision. Without these excludes a
	// test-only commit (observed 2026-10-03: internal/variantdiff/miss_fix_test.go in
	// 3f5a38eb) failed the ancestry check against a byte-identical binary and emitted a
	// spurious "rebuild with go build" WARN that churned the health signal every cycle.
	":(exclude)**/*_test.go",
	":(exclude)**/testdata/**",
}

func doctorRunningBuildState() (string, bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false
	}
	var revision string
	modified := false
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = strings.TrimSpace(setting.Value)
		case "vcs.modified":
			modified = strings.EqualFold(strings.TrimSpace(setting.Value), "true")
		}
	}
	return revision, modified
}

func currentGitRevisionForPaths(repo string, paths []string) string {
	args := []string{"-C", repo, "log", "-1", "--format=%H", "--"}
	args = append(args, paths...)
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func doctorBinarySourceParity(binaryRevision, sourceRevision string) (bool, string) {
	return doctorBinarySourceParityWithState(binaryRevision, sourceRevision, false)
}

func doctorBinarySourceParityForRepo(repo, binaryRevision, sourceRevision string, modified bool) (bool, string) {
	binaryRevision = strings.TrimSpace(binaryRevision)
	sourceRevision = strings.TrimSpace(sourceRevision)
	if binaryRevision == "" || sourceRevision == "" {
		return false, fmt.Sprintf("binary=%s source=%s; rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	// On the runtime host the working tree is *always* dirty with data files, memory snapshots,
	// and skill edits. A binary built from a commit that CONTAINS the relevant source revision is
	// correct even when vcs.modified=true. The old logic treated any dirty tree as a hard parity
	// failure, so deploys that only changed scripts/ or data/ kept the binary parity gate red.
	// Observed 2026-07-31: binary=f2d222db source=8fc0c151 vcs.modified=true, but f2d222db
	// contains 8fc0c151 and only scripts/ changed since.
	cmd := exec.Command("git", "-C", repo, "merge-base", "--is-ancestor", sourceRevision, binaryRevision)
	if err := cmd.Run(); err != nil {
		// Binary does not contain the relevant source revision. If the tree is also dirty, say so.
		if modified {
			return false, fmt.Sprintf("binary=%s source=%s vcs.modified=true and binary does not contain source; rebuild from a clean committed tree with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
				shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
		}
		return false, fmt.Sprintf("binary=%s source=%s; rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	if modified {
		return true, fmt.Sprintf("binary=%s contains source=%s (vcs.modified=true from runtime data, source paths unchanged)",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	return true, fmt.Sprintf("binary=%s contains source=%s",
		shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
}

func doctorBinarySourceParityWithState(binaryRevision, sourceRevision string, modified bool) (bool, string) {
	binaryRevision = strings.TrimSpace(binaryRevision)
	sourceRevision = strings.TrimSpace(sourceRevision)
	if modified {
		return false, fmt.Sprintf("binary=%s source=%s vcs.modified=true; rebuild from a clean committed tree with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	if binaryRevision == "" || sourceRevision == "" {
		return false, fmt.Sprintf("binary=%s source=%s; rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	if binaryRevision != sourceRevision {
		return false, fmt.Sprintf("binary=%s source=%s; rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'",
			shortDoctorRevision(binaryRevision), shortDoctorRevision(sourceRevision))
	}
	return true, "binary/source=" + shortDoctorRevision(sourceRevision)
}

func shortDoctorRevision(revision string) string {
	revision = strings.TrimSpace(revision)
	if revision == "" {
		return "unknown"
	}
	if len(revision) > 12 {
		return revision[:12]
	}
	return revision
}

// doctorBinaryOnDiskReady reports whether the ON-DISK bin/appleworm-mem is exec-usable.
//
// The parity check above compares the RUNNING binary's build revision against source, so it is
// blind to the file on disk. When an interrupted `go build -o bin/appleworm-mem` truncated that file to
// 0 BYTES (2026-10-27), the launchd hunt job stayed loaded and hunt.log stayed warm (the crash loop
// itself writes it), so hunterSelfHealingRespawn reported "self-healing" while EVERY appleworm-mem call
// died ENOEXEC. `[[ -x path ]]` and os.Stat's mode bits are both true for a 0-byte file; only the
// SIZE (and a regular-file type) separate a usable binary from a poisoned one.
//
// The stat checks are necessary but NOT sufficient: a POISONED vnode passes every one of them
// (regular, non-empty, +x) yet the kernel SIGKILLs the exec (AMFI `load code signature error 2`,
// exit 137, instant). Stat-only readiness then reports READY forever, the launcher's self-heal
// never fires, and every appleworm-mem shell-out dies while `codesign -v` still PASSES (2026-10-28: 31
// .ips crashers 08:13-08:18 = ~5 min silent total outage). So the final check is a real, bounded,
// lock-free exec-probe.
//
// Semantics intentionally mirror scripts/appleworm-mem-bin-lib.sh:appleworm_mem_bin_ready (the shell launcher
// site). Two languages cannot import, so both carry the same contract: regular file, non-empty,
// executable bit set, and a bounded exec returning a healthy exit code.
func doctorBinaryOnDiskReady(root string) (bool, string) {
	p := filepath.Join(root, "bin", "appleworm-mem")
	info, err := os.Stat(p)
	if err != nil {
		return false, fmt.Sprintf("%s missing (%v); the launcher's exec will fail — rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'", p, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Sprintf("%s is not a regular file (mode=%s)", p, info.Mode())
	}
	if info.Size() == 0 {
		return false, fmt.Sprintf("%s is 0 bytes (an interrupted 'go build -o bin/appleworm-mem' truncated it); every appleworm-mem call fails ENOEXEC — rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem'", p)
	}
	if info.Mode()&0o111 == 0 {
		return false, fmt.Sprintf("%s is not executable (mode=%s); chmod +x or rebuild", p, info.Mode())
	}
	if rc, ok := doctorBinaryExecProbe(p); !ok {
		return false, fmt.Sprintf("%s stat-usable (%d bytes) but exec-probe FAILED (rc=%s); a poisoned vnode (AMFI signature error) passes every stat check while the kernel SIGKILLs the exec — rebuild with 'go build -o bin/appleworm-mem ./cmd/appleworm-mem' then 'codesign --force --sign - bin/appleworm-mem'", p, info.Size(), rc)
	}
	return true, fmt.Sprintf("%s exec-usable (%d bytes)", p, info.Size())
}

// doctorBinaryExecProbe runs the on-disk binary with a cheap, lock-free subcommand and reports
// whether the exec itself succeeded. `ignored-list` hits commandPressureMode's default (no pressure
// lock, ~11ms) so the probe never blocks behind a long variant diff. Exit 0 (ran) and 2 (usage
// path) are healthy; 137 = AMFI SIGKILL (poisoned vnode), 126/127 = ENOEXEC, 124 = hang. The
// second return is a human-readable rc for the failure detail.
func doctorBinaryExecProbe(p string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "ignored-list")
	cmd.Stdout = nil
	cmd.Stderr = nil
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return "124 (timeout)", false
	}
	if err == nil {
		return "0", true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code := ee.ExitCode()
		if code == 2 {
			return "2", true
		}
		if code < 0 {
			return fmt.Sprintf("%d (signal %d)", code, -code), false
		}
		return fmt.Sprintf("%d", code), false
	}
	// Non-exit error: e.g. the kernel refused the exec (ENOEXEC) — cmd.Run returns *os.PathError.
	return clipDoctorDetail(err.Error()), false
}

func clipDoctorDetail(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
