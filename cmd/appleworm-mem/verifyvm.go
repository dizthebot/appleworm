package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
	"github.com/hazcod/appleworm/internal/labresources"
)

const verifyVMSmokeRunCommand = "set -e; printf 'verify-vm smoke completed\\n'; sudo -k; sudo -n true; printf 'verify-vm sudo ready\\n'; sw_vers; csrutil status"
const verifyVMHostMismatchOverrideEnv = "APPLEWORM_VERIFY_VM_ALLOW_HOST_MISMATCH_BASE"
const verifyVMGuestEnvironmentTimeoutEnv = "APPLEWORM_VERIFY_VM_ENV_PROOF_TIMEOUT"
const verifyVMGuestEnvironmentDefaultTimeout = 6 * time.Minute
const verifyVMGuestDeveloperToolsOverrideEnv = "APPLEWORM_VERIFY_VM_ALLOW_GUEST_DEVELOPER_TOOLS"
const verifyVMPoCPlaceholder = "{{POC}}"
const verifyVMBoundedObserverTriggerPlaceholder = "{{BOUNDED_OBSERVER_TRIGGER}}"
const verifyVMBoundedObserverTriggerLocalPath = "scripts/bounded-observer-trigger.sh"
const verifyVMBoundedObserverTriggerGuestPath = "/tmp/appleworm-bounded-observer-trigger.sh"

func verifyVMEmitPhase(w io.Writer, phase string, fields map[string]any) {
	if w == nil {
		return
	}
	record := map[string]any{"type": "verify-vm-phase", "phase": strings.TrimSpace(phase)}
	for key, value := range fields {
		record[key] = value
	}
	b, _ := json.Marshal(record)
	fmt.Fprintln(w, string(b))
}

func verifyVMRunCommand(raw string, smoke bool) string {
	raw = strings.TrimSpace(raw)
	if smoke && raw == "" {
		return verifyVMSmokeRunCommand
	}
	return raw
}

// verifyVMSmokeCustomRunConflict rejects -smoke combined with a custom -run.
// A smoke observation is a Tart health signal that doctor trusts via
// FeedbackRecord.Smoke; letting a target probe ride the smoke flag made a
// target-side non-zero exit flip doctor "Tart VM health" to FAIL
// (2026-10-15-verifyvm-smoke-flag-custom-run.md).
func verifyVMSmokeCustomRunConflict(raw string, smoke bool) string {
	if smoke && strings.TrimSpace(raw) != "" {
		return "-smoke runs the built-in Tart health command and cannot be combined with -run; drop -smoke for target probes"
	}
	return ""
}

func verifyVMPoCPreflight(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat poc: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("poc must be a regular file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read poc: %w", err)
	}
	return data, nil
}

func waitVerifyVMGuestEnvironment(
	probe func() string,
	timeout time.Duration,
	sleep func(time.Duration),
	now func() time.Time,
) (string, bool) {
	deadline := now().Add(timeout)
	var output string
	for {
		output = probe()
		guest := parseVerifyVMGuestOSProbe(output)
		hasSIP := strings.Contains(strings.ToLower(output), "integrity protection status:")
		if hasSIP && guest.Version != "" && guest.Build != "" {
			return output, true
		}
		if !now().Before(deadline) {
			return output, false
		}
		sleep(2 * time.Second)
	}
}

func verifyVMGuestEnvironmentTimeout() time.Duration {
	s := strings.TrimSpace(os.Getenv(verifyVMGuestEnvironmentTimeoutEnv))
	if s == "" {
		return verifyVMGuestEnvironmentDefaultTimeout
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute {
		return verifyVMGuestEnvironmentDefaultTimeout
	}
	return d
}

func verifyVMGuestEnvironmentProbe(output string, err error) string {
	if err == nil {
		return output
	}
	if strings.TrimSpace(output) == "" {
		return err.Error()
	}
	return output + "\n" + err.Error()
}

func verifyVMGuestEnvironmentFailureEvidence(timeout time.Duration, lastProbe string) string {
	evidence := fmt.Sprintf("guest environment proof incomplete after %s", timeout.Round(time.Second))
	if detail := clipVerifyVMEvidence(lastProbe); detail != "" {
		evidence += ": last probe: " + detail
	}
	return evidence
}

func verifyVMExpandPoCPlaceholder(command, guestPoCPath string) (string, error) {
	if !strings.Contains(command, verifyVMPoCPlaceholder) {
		return command, nil
	}
	if strings.TrimSpace(guestPoCPath) == "" {
		return "", fmt.Errorf("%s requires -poc", verifyVMPoCPlaceholder)
	}
	return strings.ReplaceAll(command, verifyVMPoCPlaceholder, shellQuote(guestPoCPath)), nil
}

func verifyVMExpandGuestPlaceholders(command, guestPoCPath, guestObserverTriggerPath string) (string, error) {
	expanded, err := verifyVMExpandPoCPlaceholder(command, guestPoCPath)
	if err != nil {
		return "", err
	}
	if !strings.Contains(expanded, verifyVMBoundedObserverTriggerPlaceholder) {
		return expanded, nil
	}
	if strings.TrimSpace(guestObserverTriggerPath) == "" {
		return "", fmt.Errorf("%s requires helper upload", verifyVMBoundedObserverTriggerPlaceholder)
	}
	return strings.ReplaceAll(expanded, verifyVMBoundedObserverTriggerPlaceholder, shellQuote(guestObserverTriggerPath)), nil
}

func verifyVMCommandsNeedBoundedObserverTrigger(commands ...string) bool {
	for _, command := range commands {
		if strings.Contains(command, verifyVMBoundedObserverTriggerPlaceholder) {
			return true
		}
	}
	return false
}

func verifyVMBoundedObserverTriggerPreflight() ([]byte, error) {
	data, err := os.ReadFile(verifyVMBoundedObserverTriggerLocalPath)
	if err != nil {
		return nil, fmt.Errorf("%s requires %s: %w", verifyVMBoundedObserverTriggerPlaceholder, verifyVMBoundedObserverTriggerLocalPath, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%s helper is empty: %s", verifyVMBoundedObserverTriggerPlaceholder, verifyVMBoundedObserverTriggerLocalPath)
	}
	return data, nil
}

func verifyVMShellCommandsPreflight(build, run, control string) error {
	for _, candidate := range []struct {
		label   string
		command string
	}{
		{label: "build", command: build},
		{label: "run", command: run},
		{label: "control", command: control},
	} {
		if strings.TrimSpace(candidate.command) == "" {
			continue
		}
		output, err := exec.Command("sh", "-n", "-c", candidate.command).CombinedOutput()
		if err != nil {
			detail := strings.TrimSpace(string(output))
			if detail == "" {
				detail = err.Error()
			}
			return fmt.Errorf("%s command shell syntax: %s", candidate.label, detail)
		}
	}
	return nil
}

// verifyVMPoCReferencePreflight fails closed, BEFORE any VM clone/boot, when a
// guest command references the uploaded PoC by a path that is not the staged
// guest path. `-poc <file>` uploads to /tmp/<basename>; a command that instead
// says `./<basename>` (or a bare `<basename>`) resolves against the guest home
// directory, so the run reaches the guest and only then dies with
// "chmod: ./x: No such file or directory" or "can't open input file: ./x".
// That burned a full clone+boot per occurrence and always landed
// TARGET_TRIGGER_SENT=0 (feedback ledger 2026-08-21/22: interleaved_groom_probe.sh,
// cross_uid_same_victim_probe.zsh, protected_sizeclass_probe.zsh). Commands are
// checked AFTER {{POC}} expansion, so a correct invocation already carries the
// staged path literally. A reference the command set itself creates (cp/mv/ln/
// install/tee/redirect into that path) is legitimate and is not flagged.
func verifyVMPoCReferencePreflight(guestPoCPath, build, run, control string) error {
	guestPoCPath = strings.TrimSpace(guestPoCPath)
	if guestPoCPath == "" {
		return nil
	}
	base := filepath.Base(guestPoCPath)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil
	}
	candidates := []struct {
		label   string
		command string
	}{
		{label: "build", command: build},
		{label: "run", command: run},
		{label: "control", command: control},
	}
	joined := strings.Join([]string{build, run, control}, "\n")
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate.command) == "" {
			continue
		}
		for _, ref := range verifyVMUnstagedPoCReferences(candidate.command, guestPoCPath, base) {
			if verifyVMCommandCreatesPath(joined, ref) {
				continue
			}
			return fmt.Errorf("%s command references the uploaded PoC as %q, but -poc stages it at %s; use {{POC}} (or the exact staged path) so the guest can find it",
				candidate.label, ref, guestPoCPath)
		}
	}
	return nil
}

// verifyVMUnstagedPoCReferences returns command tokens whose final path element
// is the uploaded PoC basename but which are not the staged guest path.
func verifyVMUnstagedPoCReferences(command, guestPoCPath, base string) []string {
	residual := strings.ReplaceAll(command, guestPoCPath, " ")
	if !strings.Contains(residual, base) {
		return nil
	}
	var refs []string
	seen := map[string]bool{}
	for _, field := range strings.FieldsFunc(residual, verifyVMCommandTokenSplit) {
		token := strings.Trim(field, "'\"`")
		if token == "" || token == guestPoCPath {
			continue
		}
		if filepath.Base(token) != base {
			continue
		}
		if seen[token] {
			continue
		}
		seen[token] = true
		refs = append(refs, token)
	}
	return refs
}

func verifyVMCommandTokenSplit(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>', '=', ',':
		return true
	}
	return false
}

// verifyVMCommandCreatesPath reports whether the command set materializes ref
// itself (copy/move/link/install/tee destination or a shell redirect target),
// in which case a later reference to that relative path is legitimate.
func verifyVMCommandCreatesPath(joined, ref string) bool {
	quoted := regexp.QuoteMeta(ref)
	for _, pattern := range []string{
		`(?:^|[\s;&|(])(?:cp|mv|ln|install|tee)\b[^\n;&|]*?['"` + "`" + `]?` + quoted + `['"` + "`" + `]?(?:$|[\s;&|)])`,
		`>>?\s*['"` + "`" + `]?` + quoted + `['"` + "`" + `]?(?:$|[\s;&|)])`,
	} {
		if regexp.MustCompile(pattern).MatchString(joined) {
			return true
		}
	}
	return false
}

func verifyVMGuestDeveloperToolPreflight(build, run, control string, allow bool) error {
	if allow {
		return nil
	}
	for _, candidate := range []struct {
		label   string
		command string
	}{
		{label: "build", command: build},
		{label: "run", command: run},
		{label: "control", command: control},
	} {
		tool := verifyVMGuestDeveloperTool(candidate.command)
		if tool == "" {
			continue
		}
		return fmt.Errorf("%s command uses guest developer tool %q; runtime Tart bases do not include developer tools. Compile on the host, upload the executable with -poc, and use -build %q. %s=1 only applies to an unmanaged one-off -base VM that actually ships the tool; it is ignored for APPLEWORM-managed runtime SIP bases and setting it there just burns a clone+boot",
			candidate.label, tool, "chmod +x {{POC}}", verifyVMGuestDeveloperToolsOverrideEnv)
	}
	return nil
}

// verifyVMManagedRuntimeBaseRoles are the lab-resources roles for APPLEWORM-managed
// Tart SIP bases. scripts/tart-base-refresh.sh rebuilds those from a stock
// UniversalMac IPSW, so they provably ship without developer tools.
var verifyVMManagedRuntimeBaseRoles = map[string]bool{
	"verify-sipoff":        true,
	"sip-dependent-verify": true,
}

// verifyVMManagedRuntimeBase reports whether baseName is an APPLEWORM-managed
// runtime SIP base, derived from the configured lab inventory rather than a
// hardcoded base list.
func verifyVMManagedRuntimeBase(lab labresources.Resources, baseName string) bool {
	baseName = strings.TrimSpace(baseName)
	if baseName == "" {
		return false
	}
	for _, managed := range []string{lab.SIPOffBase(), lab.SIPOffFallbackBase(), lab.SIPOnBase()} {
		managed = strings.TrimSpace(managed)
		if managed != "" && strings.EqualFold(managed, baseName) {
			return true
		}
	}
	for _, base := range lab.Tart.Bases {
		if !strings.EqualFold(strings.TrimSpace(base.Name), baseName) {
			continue
		}
		if verifyVMManagedRuntimeBaseRoles[strings.ToLower(strings.TrimSpace(base.Role))] {
			return true
		}
	}
	return false
}

// verifyVMGuestDeveloperToolsAllowed reports whether the caller opt-in may lift
// the guest developer-tool guard for baseName. The opt-in is caller-supplied,
// so it is never sufficient on its own: on an APPLEWORM-managed runtime SIP base the
// tools are provably absent, and honouring the opt-in only converts a free
// preflight rejection into a full clone+boot that ends in an opaque
// xcode-select "No developer tools were found" run_error with
// TARGET_TRIGGER_SENT=0. A one-off operator-imported -base VM may still opt in.
func verifyVMGuestDeveloperToolsAllowed(lab labresources.Resources, baseName string) bool {
	if strings.TrimSpace(os.Getenv(verifyVMGuestDeveloperToolsOverrideEnv)) != "1" {
		return false
	}
	if strings.TrimSpace(baseName) == "" {
		// Fail closed: an unresolved base cannot be shown to ship the tool.
		return false
	}
	return !verifyVMManagedRuntimeBase(lab, baseName)
}

// verifyVMShebangDeveloperTool returns the developer tool named by a shebang
// line, resolving /usr/bin/env indirection, or "" when the interpreter is a
// stock shell.
func verifyVMShebangDeveloperTool(line string) string {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#!"))
	if line == "" {
		return ""
	}
	tools := map[string]bool{}
	for _, tool := range verifyVMGuestDeveloperToolList {
		tools[tool] = true
	}
	for _, field := range strings.Fields(line) {
		if strings.HasPrefix(field, "-") {
			continue
		}
		name := field
		if idx := strings.LastIndex(name, "/"); idx >= 0 {
			name = name[idx+1:]
		}
		if name == "env" {
			continue
		}
		if tools[name] {
			return name
		}
		return ""
	}
	return ""
}

// verifyVMGuestDeveloperToolPoCPreflight rejects an uploaded PoC SCRIPT whose
// shebang or command-position body needs a guest developer tool. The guest
// build/run/control strings can be clean while the uploaded script still shells
// out to python3 or clang inside the guest; without this scan that dependency is
// only discovered after a full clone+boot, as an opaque xcode-select
// "No developer tools were found" failure with TARGET_TRIGGER_SENT=0. Only
// payloads that declare a shebang are scanned, so malformed binary or text PoC
// INPUTS are never inspected.
func verifyVMGuestDeveloperToolScriptPreflight(path string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if !bytes.HasPrefix(data, []byte("#!")) {
		return nil
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return nil
	}
	remedy := fmt.Sprintf("runtime Tart bases do not include developer tools. Rewrite the payload with stock shell tools, or compile it on the host and upload the executable with -poc plus -build %q. The %s opt-in is ignored for APPLEWORM-managed runtime SIP bases.",
		"chmod +x {{POC}}", verifyVMGuestDeveloperToolsOverrideEnv)
	lines := strings.Split(string(data), "\n")
	if tool := verifyVMShebangDeveloperTool(lines[0]); tool != "" {
		return fmt.Errorf("poc %s runs under guest developer tool %q (shebang %q); %s",
			strings.TrimSpace(path), tool, strings.TrimSpace(lines[0]), remedy)
	}
	for offset, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		match := verifyVMGuestDeveloperToolCommandPositionRe.FindStringSubmatch(line)
		if len(match) < 3 {
			continue
		}
		excerpt := trimmed
		if len(excerpt) > 120 {
			excerpt = excerpt[:120]
		}
		return fmt.Errorf("poc %s line %d invokes guest developer tool %q (%s); %s",
			strings.TrimSpace(path), offset+2, match[2], excerpt, remedy)
	}
	return nil
}

func verifyVMGuestDeveloperToolPoCPreflight(path string, data []byte, allow bool) error {
	if allow {
		return nil
	}
	if err := verifyVMGuestDeveloperToolScriptPreflight(path, data); err != nil {
		return err
	}
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	var tarSource io.Reader
	if strings.HasSuffix(lowerPath, ".tar.gz") || strings.HasSuffix(lowerPath, ".tgz") {
		gzipReader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		defer gzipReader.Close()
		tarSource = gzipReader
	} else if strings.HasSuffix(lowerPath, ".tar") {
		tarSource = bytes.NewReader(data)
	} else {
		return nil
	}
	tarReader := tar.NewReader(tarSource)
	for {
		header, nextErr := tarReader.Next()
		if errors.Is(nextErr, io.EOF) {
			return nil
		}
		if nextErr != nil {
			return nil
		}
		if !header.FileInfo().Mode().IsRegular() || header.Size <= 0 {
			continue
		}
		const maxScriptBytes = 2 << 20
		member, readErr := io.ReadAll(io.LimitReader(tarReader, maxScriptBytes+1))
		if readErr != nil {
			return nil
		}
		memberPath := strings.TrimSpace(path) + "!" + strings.TrimSpace(header.Name)
		if len(member) > maxScriptBytes {
			if bytes.HasPrefix(member, []byte("#!")) {
				return fmt.Errorf("poc %s is an executable script larger than the %d-byte admission scan limit; split it or upload a host-built executable", memberPath, maxScriptBytes)
			}
			continue
		}
		if err := verifyVMGuestDeveloperToolScriptPreflight(memberPath, member); err != nil {
			return err
		}
	}
}

func verifyVMGuestDeveloperTool(command string) string {
	match := verifyVMGuestDeveloperToolRe.FindStringSubmatch(strings.TrimSpace(command))
	if len(match) < 4 {
		return ""
	}
	return match[3]
}

// verifyVMGuestCoreutilsTimeoutWrapper returns the coreutils timeout wrapper
// ("timeout"/"gtimeout") used in command position, or "" when none is present.
func verifyVMGuestCoreutilsTimeoutWrapper(command string) string {
	match := verifyVMGuestCoreutilsTimeoutWrapperRe.FindStringSubmatch(command)
	if len(match) < 3 {
		return ""
	}
	return match[2]
}

// verifyVMGuestCoreutilsWrapperPreflight fails closed, BEFORE any VM clone/boot,
// when build/run/control wrap a guest command in the GNU coreutils timeout
// binary. Stock macOS Tart bases do not ship timeout/gtimeout, so the wrapper
// reaches the guest shell and dies "command not found; target command not
// launched" only after a full clone+boot. verify-vm already bounds every guest
// command via -timeout, so the correct fix is to drop the wrapper.
func verifyVMGuestCoreutilsWrapperPreflight(build, run, control string) error {
	for _, candidate := range []struct {
		label   string
		command string
	}{
		{label: "build", command: build},
		{label: "run", command: run},
		{label: "control", command: control},
	} {
		wrapper := verifyVMGuestCoreutilsTimeoutWrapper(candidate.command)
		if wrapper == "" {
			continue
		}
		return fmt.Errorf("%s command wraps the guest command in %q; stock macOS Tart bases do not ship timeout/gtimeout (coreutils). Drop the wrapper and bound the run with verify-vm -timeout <seconds> instead",
			candidate.label, wrapper)
	}
	return nil
}

// maybeRestoreGatekeeperInGuest enforces the SIP-on lab contract that
// Gatekeeper assessments are enabled. If the guest reports SIP enabled but
// assessments disabled, it tries to re-enable them and records the outcome.
// This is exposed as a helper so unit tests can cover the recovery path.
func maybeRestoreGatekeeperInGuest(res map[string]any, name string, guestExec func(string, int, string) (string, error)) {
	sipEnabled, _ := res["sip_enabled"].(bool)
	if !sipEnabled {
		return
	}
	spctlStatus, _ := guestExec(name, 20, "spctl --status")
	res["spctl_status"] = strings.TrimSpace(spctlStatus)
	if strings.Contains(strings.ToLower(spctlStatus), "assessments disabled") {
		if enableOut, enableErr := guestExec(name, 30, "sudo spctl --master-enable 2>&1"); enableErr != nil {
			res["gatekeeper_enable_error"] = strings.TrimSpace(enableOut + " " + enableErr.Error())
		} else {
			res["gatekeeper_enabled_in_guest"] = true
			spctlStatus, _ = guestExec(name, 20, "spctl --status")
			res["spctl_status"] = strings.TrimSpace(spctlStatus)
		}
	}
}

// resolveVerifyVMBaseSelector canonicalizes a redundant explicit base when it
// names exactly the configured base selected by -sip-on or -sip-off. Generated
// harnesses have repeatedly supplied both spellings of the same selection; that
// is safe to accept, while a different explicit base remains a hard conflict.
func resolveVerifyVMBaseSelector(base string, sipOff, sipOn bool, configuredOff, configuredOn string) (string, bool, string, error) {
	base = strings.TrimSpace(base)
	if sipOff && sipOn {
		return "", false, "", fmt.Errorf("-sip-off and -sip-on conflict")
	}
	wantSIP := ""
	configured := ""
	if sipOff {
		wantSIP, configured = "off", strings.TrimSpace(configuredOff)
	} else if sipOn {
		wantSIP, configured = "on", strings.TrimSpace(configuredOn)
	}
	if wantSIP != "" {
		if base != "" && base != configured {
			return "", false, "", fmt.Errorf("-base %q conflicts with configured SIP-%s base %q", base, wantSIP, configured)
		}
		if configured == "" {
			return "", false, "", fmt.Errorf("selected Tart SIP-%s base is empty", wantSIP)
		}
		return configured, false, wantSIP, nil
	}
	if base == "" {
		return "", false, "", fmt.Errorf("choose exactly one of -sip-off, -sip-on, or -base; no default verify base")
	}
	return base, true, "", nil
}

// cmdVerifyVM runs a PoC inside a throwaway Tart VM clone so kernel/IOKit
// panics isolate to the VM instead of the host.
func cmdVerifyVM(args []string) {
	fs := flag.NewFlagSet("verify-vm", flag.ExitOnError)
	labConfig := fs.String("lab-config", "", "lab resources YAML path; overrides APPLEWORM_LAB_RESOURCES_CONFIG")
	base := fs.String("base", "", "explicit Tart base VM name; use for one-off bases not selected from lab resources")
	sipOff := fs.Bool("sip-off", false, "verify in the configured SIP-off Tart base; reachability artifact only for SIP-dependent claims")
	sipOn := fs.Bool("sip-on", false, "verify in the configured SIP-on Tart base; REQUIRED for SIP-dependent findings so a real SIP-on run can clear apple-verify-gates §2b hold")
	poc := fs.String("poc", "", "local path to PoC file pushed to guest /tmp; use {{POC}} in guest commands for its exact path")
	build := fs.String("build", "", "setup/preflight command run in guest; use {{POC}} for the uploaded path. Runtime bases lack guest developer tools; compile C/ObjC/Swift PoCs on host and upload the executable")
	run := fs.String("run", "", "run command in guest (the trigger); use {{POC}} for the exact uploaded PoC path")
	smoke := fs.Bool("smoke", false, "run a built-in guest smoke command for Tart resource-gate audits when -run is omitted")
	repairMethod := fs.String("repair-method", "", "typed repair method that justifies retrying a failed historical-base smoke")
	bootSecs := verifyVMSecondsFlag{value: 150}
	runSecs := verifyVMSecondsFlag{value: 150}
	fs.Var(&bootSecs, "boot", "max wait for guest boot; accepts seconds or Go duration, e.g. 150, 150s, 2m30s")
	fs.Var(&runSecs, "timeout", "max run command duration; accepts seconds or Go duration, e.g. 150, 150s, 2m30s")
	keep := fs.Bool("keep", false, "do not delete VM (debug)")
	expectFn := fs.String("expect-fn", "", "require the crash .ips faulting function to contain this substring (correlate the crash to the claimed leaf; rejects a stray unrelated .ips)")
	profileID := fs.String("profile", "", "Tart VM profile id from lab-resources tart.profiles; defaults to the configured default profile. A profile with graphics:true boots the clone WITH a display, which is what lets guest auto-login reach an Aqua session (gui/501) for LimitLoadToSessionType=Aqua victims such as QuickLook/ExtensionKit hosts")
	control := fs.String("control", "", "benign-control run command; use {{POC}} for the exact uploaded PoC path; if the payload 'crashes' but the control produces the SAME crash signal, the crash is environmental -> downgraded (payload-vs-control differential)")
	_ = fs.Parse(args)

	lab, err := loadLabResources(*labConfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm lab-resources:", err)
		os.Exit(1)
	}
	vmProfile, profileErr := resolveTartVMProfile(lab, *profileID)
	if profileErr != nil {
		fmt.Fprintln(os.Stderr, "verify-vm profile:", profileErr)
		os.Exit(1)
	}
	baseName, explicitBase, wantSIP, selectorErr := resolveVerifyVMBaseSelector(
		*base, *sipOff, *sipOn, verifyVMSelectedSIPOffBase(lab), lab.SIPOnBase(),
	)
	if selectorErr != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", selectorErr)
		fs.Usage()
		os.Exit(2)
	}

	runCommand := verifyVMRunCommand(*run, *smoke)
	if *smoke && (strings.TrimSpace(*poc) != "" || strings.TrimSpace(*build) != "") {
		fmt.Fprintln(os.Stderr, "verify-vm: -smoke cannot be combined with -poc or -build")
		os.Exit(2)
	}
	if msg := verifyVMSmokeCustomRunConflict(*run, *smoke); msg != "" {
		fmt.Fprintln(os.Stderr, "verify-vm:", msg)
		os.Exit(2)
	}
	if runCommand == "" {
		fmt.Fprintln(os.Stderr, "verify-vm: -run required (or use -smoke)")
		os.Exit(2)
	}
	pocData, err := verifyVMPoCPreflight(*poc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	guestPoCPath := ""
	if strings.TrimSpace(*poc) != "" {
		guestPoCPath = "/tmp/" + sanitizeName(*poc)
	}
	guestObserverTriggerPath := ""
	var boundedObserverTriggerData []byte
	if verifyVMCommandsNeedBoundedObserverTrigger(*build, runCommand, *control) {
		guestObserverTriggerPath = verifyVMBoundedObserverTriggerGuestPath
		boundedObserverTriggerData, err = verifyVMBoundedObserverTriggerPreflight()
		if err != nil {
			fmt.Fprintln(os.Stderr, "verify-vm:", err)
			os.Exit(2)
		}
	}
	runCommand, err = verifyVMExpandGuestPlaceholders(runCommand, guestPoCPath, guestObserverTriggerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	expandedBuild, err := verifyVMExpandGuestPlaceholders(*build, guestPoCPath, guestObserverTriggerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	expandedControl, err := verifyVMExpandGuestPlaceholders(*control, guestPoCPath, guestObserverTriggerPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	if err := verifyVMShellCommandsPreflight(expandedBuild, runCommand, expandedControl); err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	if err := verifyVMGuestCoreutilsWrapperPreflight(expandedBuild, runCommand, expandedControl); err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	guestToolsAllowed := verifyVMGuestDeveloperToolsAllowed(lab, baseName)
	if err := verifyVMGuestDeveloperToolPreflight(expandedBuild, runCommand, expandedControl, guestToolsAllowed); err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	if err := verifyVMGuestDeveloperToolPoCPreflight(*poc, pocData, guestToolsAllowed); err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}
	if err := verifyVMPoCReferencePreflight(guestPoCPath, expandedBuild, runCommand, expandedControl); err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm:", err)
		os.Exit(2)
	}

	name := fmt.Sprintf("%s-%d", strings.TrimSpace(lab.Tart.ClonePrefix), os.Getpid())
	pocEvidencePath, pocSHA, err := persistVerifyVMPoC(name, *poc, pocData)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify-vm: preserve PoC input:", err)
		os.Exit(2)
	}
	res := map[string]any{
		"vm":                  name,
		"base":                baseName,
		"status":              "error",
		"target_trigger_sent": false,
		"cleanup_complete":    false,
	}
	if pocEvidencePath != "" {
		res["poc_evidence_path"] = pocEvidencePath
		res["poc_sha256"] = pocSHA
	}
	if *sipOff && lab.SIPOffFallbackBase() != "" && baseName == lab.SIPOffFallbackBase() {
		res["sip_off_fallback_used"] = true
		res["sip_off_fallback_from"] = lab.SIPOffBase()
	}
	host := readDoctorHostOS()
	res["host_macos_version"] = host.Version
	res["host_build"] = host.Build
	if *smoke {
		res["smoke"] = true
	}
	reconcileAfter := time.Now().Add(verifyVMFeedbackDeadline(
		verifyVMRunLockTimeout(),
		time.Duration(bootSecs.Int())*time.Second,
		time.Duration(runSecs.Int())*time.Second,
		strings.TrimSpace(expandedControl) != "",
	))
	if blocker := verifyVMHistoricalSmokeRetryBlocker(lab, baseName, explicitBase, *smoke, *repairMethod, learning.FeedbackRecords(0)); blocker != "" {
		res["evidence"] = blocker
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		os.Exit(1)
	}
	feedbackInput := verifyVMFeedbackInput(*poc, *repairMethod)
	if admissionErr := verifyVMBaseHostPreflight(lab, baseName, wantSIP, explicitBase, host); admissionErr != nil {
		res["evidence"] = admissionErr.Error()
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		os.Exit(1)
	}
	if err := verifyVMGUIBaseAdmission(lab, baseName, vmProfile.Graphics); err != nil {
		res["status"] = "gui_session_unverified"
		res["pre_target"] = true
		res["cleanup_complete"] = true
		res["failure_subtype"] = "gui-session"
		res["blocker_class"] = "external-admission"
		res["evidence"] = err.Error()
		b, _ := json.Marshal(res)
		fmt.Println(string(b))
		os.Exit(1)
	}
	emit := func() { b, _ := json.Marshal(res); fmt.Println(string(b)) }
	phase := func(phaseName string) {
		verifyVMEmitPhase(os.Stderr, phaseName, map[string]any{
			"vm": name, "target_trigger_sent": res["target_trigger_sent"] == true, "cleanup_complete": res["cleanup_complete"] == true,
		})
	}

	// A health-watchdog smoke whose base was rebuilt after a base-absent park must
	// self-clear that stale park, or admission below refuses it forever and doctor
	// Tart VM health never recovers. Only the smoke path, and only when the base is
	// actually present now; the smoke that follows re-parks honestly on a real boot
	// failure. Runs before the action is minted so the resource_delta is the newest
	// observation the admission scan sees.
	if *smoke {
		smokeLead := "verify-vm:" + strings.TrimSpace(baseName)
		if subtype, cleared := verifyVMSmokeAutoClearBaseAbsentPark(
			smokeLead, baseName,
			learning.LeadResourceParkSubtype,
			func() bool {
				inv, _, invErr := tartFleetInventoryFromCommand(tartCmd)
				if invErr != nil {
					return false
				}
				want := strings.TrimSpace(baseName)
				for _, n := range inv.Names {
					if strings.TrimSpace(n) == want {
						return true
					}
				}
				return false
			},
			learning.RecordFeedback,
		); cleared {
			res["base_absent_park_auto_cleared"] = subtype
		}
	}

	// Mirror of the base-absent self-clear for the gui-session subtype (the 7-day
	// SIP-on outage after the 2026-11-30 seed reboot): the host re-auto-logins, but
	// the stale gui-session park blocks admission before the live host-session check
	// re-runs, so the smoke acknowledges the session's return the same way.
	if *smoke {
		guiSmokeLead := "verify-vm:" + strings.TrimSpace(baseName)
		if subtype, cleared := verifyVMSmokeAutoClearGUISessionPark(
			guiSmokeLead,
			learning.LeadResourceParkSubtype,
			func() bool { _, absent := verifyVMGUISessionBlocker(); return !absent },
			learning.RecordFeedback,
		); cleared {
			res["gui_session_park_auto_cleared"] = subtype
		}
	}

	// Provenance sweep: a base-absent park is bound to a specific base. When the host build moves
	// on, the watchdog stops smoking the old base, so its park is never self-cleared above and
	// lingers forever (9k+ stale rows accumulated on M2, inflating Tart-health analytics and the
	// 34 MB feedback ledger). A park for a base that is no longer a protected target cannot speak
	// to the current verification target, so it is provenance-dead and invalidated here. Runs every
	// smoke tick (watchdog cadence) and clears ONLY non-target bases, so it can never mask a real
	// current-target failure.
	if *smoke {
		protectedBases := map[string]bool{}
		for _, b := range lab.ProtectedTartBases() {
			if tb := strings.TrimSpace(b); tb != "" {
				protectedBases[tb] = true
			}
		}
		if n := verifyVMClearStaleNonTargetBaseParks(protectedBases, learning.ParkedTartBaseAbsenceLeads, learning.RecordFeedback); n > 0 {
			res["stale_non_target_base_parks_cleared"] = n
		}
	}

	// Run-slot contention is admission telemetry, not a target attempt. Acquire
	// capacity before creating a feedback action so a busy verifier cannot mint
	// repeated action/hold pairs for later reconciliation.
	phase("run-slot-wait")
	actionID, runUnlock, admissionErr := verifyVMRunSlotAdmitAndRecordAction(
		func() (func(), error) { return lockVerifyVMRunSlot(verifyVMMaxConcurrent(), verifyVMRunLockTimeout()) },
		func() (string, error) {
			return recordVerifyVMAction(baseName, feedbackInput, runCommand, *smoke, reconcileAfter)
		},
	)
	if admissionErr != nil {
		verifyVMRunSlotContention(res, "verify-vm run-slot contention: "+admissionErr.Error())
		emit()
		os.Exit(1)
	}
	defer runUnlock()
	if actionID == "" {
		res["feedback_action_error"] = "feedback action returned an empty id"
	} else {
		res["feedback_action_id"] = actionID
	}

	cleanup := func() { runUnlock(); res["cleanup_complete"] = true; phase("cleanup") }
	// finish is idempotent: the signal closer and the main path can race, and the
	// feedback ledger must receive exactly one observation for this action.
	finish := onceFinisher(func(code int) {
		finishVerifyVMRun(baseName, feedbackInput, runCommand, res, code, emit, cleanup, os.Exit)
	})

	// ARM POINT. The feedback action now exists in the ledger, so from here on every
	// termination path MUST write the paired observation. A bare emit()/os.Exit() past
	// this line orphans the action; the doctor watchdog then invents a synthetic
	// transient-infra/retry-later observation 45+ minutes later, which is both a lie
	// about what happened and the top recurring "error" signature in the loop. Route
	// every exit through finish(), including asynchronous termination by signal.
	// TestVerifyVMHasNoUnpairedExitAfterActionArm enforces this structurally.
	stopSignalCloser := installVerifyVMSignalCloser(res, finish)
	defer stopSignalCloser()

	// Host-wide runtime VM lock: exactly one APPLEWORM Tart VM may run at a time.
	// Acquire it before the store lock so all APPLEWORM components use the same lock order
	// (runtime -> store) and avoid cross-component deadlock.
	phase("runtime-lock-wait")
	runtimeUnlock, lockErr := lockVerifyVMRuntime(true, verifyVMRunLockTimeout(), tartCmd)
	if lockErr != nil {
		res["status"] = "run_error"
		verifyVMRunSlotContention(res, "verify-vm runtime VM lock contention: "+lockErr.Error())
		finish(1)
	}
	cleanup = func() { runtimeUnlock(); runUnlock(); res["cleanup_complete"] = true; phase("cleanup") }

	if blocker := verifyVMCVEVictimReadinessBlocker(lab, baseName, explicitBase, *smoke, time.Now()); blocker != "" {
		res["evidence"] = blocker
		finish(1)
	}
	// Admission must account for the whole Tart fleet, not just verify-vm lock
	// files. Manual/direct Tart guests also consume the host's VM slots and were
	// causing clone+boot_timeout loops with no target signal.
	// PREFLIGHT ONLY — must not be fatal. reapOrphanClones() below is what frees a fleet slot
	// leaked by a SIGKILLed or timed-out prior run, and it runs AFTER this point (it needs the
	// base lock). Failing here meant the check that a leaked slot breaks executed before the
	// reap that fixes it: observed 2026-07-31, five consecutive verify-vm cycles errored with
	// "tart fleet full: running_vms=1 cap=1 running=appleworm-vm-36668" while appleworm-vm-36668 was
	// itself a timed-out run holding the only slot. The authoritative wait happens after the reap.
	if fleetEvidence, _ := waitForTartFleetRunCapacity(verifyVMMaxConcurrent(), 0, tartCmd, time.Sleep, time.Now); strings.TrimSpace(fleetEvidence) != "" {
		res["tart_fleet_preflight"] = fleetEvidence
	}

	// The dominant verify-vm infra failure on this host is `tart clone` returning
	// `utimes(2) Operation not permitted` (225 obs, ~57% of ALL verify-vm failures — the
	// oracle succeeded only ~12% of the time). Root cause is CONCURRENT base access: when
	// one verify-vm run does `tart stop <base>` (or clone) while another breadth worker
	// clones the SAME base, the stop dirties the base's files under the other's clone ->
	// utimes EPERM. A single/manual clone never reproduces it; only the loop's concurrent
	// runs do. Fix: serialize the stop+clone critical section across ALL verify-vm
	// processes with a cross-process flock, and reap orphaned clones left by SIGKILLed
	// prior runs (the defer cleanup below cannot fire on kill/crash/redeploy).
	phase("store-lock-wait")
	unlock, lockErr := lockVerifyBaseWithin(verifyVMRunLockTimeout())
	if lockErr != nil {
		res["evidence"] = lockErr.Error()
		finish(1)
	}
	defer unlock()
	cleanup = func() {
		runtimeUnlock()
		runUnlock()
		unlock()
		res["cleanup_complete"] = true
		phase("cleanup")
	}
	reapOrphanClones(strings.TrimSpace(lab.Tart.ClonePrefix), lab.Tart.ProtectedBases...)
	// reapOrphanClones is name-keyed and only frees APPLEWORM-owned `<...>-<pid>` clones. A guest
	// with any other name that outlived its creator is still counted by the capacity wait
	// below and can never be freed by any name-keyed reaper, which wedges the entire verify
	// lane permanently. Free those by OWNERSHIP before the authoritative wait.
	if orphanEvidence := reapUnownedRunningGuests(tartCmd, hostProcessSnapshot); strings.TrimSpace(orphanEvidence) != "" {
		res["tart_unowned_guest_reap"] = orphanEvidence
	}
	// AUTHORITATIVE wait, and it must come AFTER the reap: only here is a slot leaked by a dead
	// prior run actually free. Previously this passed timeout 0 and failed instantly, so the real
	// wait never happened at all -- the 30s one above ran before the reap and the one that mattered
	// did not wait.
	if fleetEvidence, fleetErr := waitForTartFleetRunCapacity(verifyVMMaxConcurrent(), verifyVMFleetSlotTimeout(), tartCmd, time.Sleep, time.Now); fleetErr != nil {
		verifyVMRunSlotContention(res, "verify-vm run-slot contention: "+fleetEvidence)
		finish(1)
	} else if strings.TrimSpace(fleetEvidence) != "" {
		res["tart_fleet_preflight"] = fleetEvidence
	}
	// CHEAP FILTER before the clone. Virtualization.framework mints its per-VM
	// host key against the invoking user's Aqua session; without one `tart run`
	// dies with VZErrorDomain -9 and no guest ever starts. Discovering that
	// downstream cost a clone plus a full boot deadline and produced an
	// UNSUBTYPED boot_timeout, which is why ApplyFeedbackEscalationResourceState
	// (it gates on a typed resource-absence subtype) never parked the calling
	// lead and every affected row re-ran identically on the next lease. Emitting
	// the typed `gui-session` subtype here engages that existing park.
	if guiEvidence, absent := verifyVMGUISessionBlocker(); absent {
		res["status"] = "gui_session_absent"
		res["failure_subtype"] = "gui-session"
		res["blocker_class"] = "external-admission"
		res["pre_target"] = true
		res["evidence"] = guiEvidence
		finish(1)
	}
	phase("clone")
	cloneOut, cloneErr, cloneAttempts := cloneTartVMWithRetry(baseName, name, tartCmd, time.Sleep)
	if cloneErr != nil {
		res["evidence"] = fmt.Sprintf("clone failed after %d retries: %s%s", cloneAttempts, cloneOut, cloneErr.Error())
		finish(1)
	}

	cleaned := false
	var runProcess *os.Process
	cleanup = func() {
		if cleaned {
			return
		}
		cleaned = true
		if err := cleanupVerifyVMClone(*keep, name, func() {
			if runProcess != nil {
				_ = runProcess.Kill()
			}
		}, tartCmd); err != nil {
			res["cleanup_error"] = err.Error()
		}
		res["cleanup_complete"] = res["cleanup_error"] == nil
		phase("cleanup")
		runtimeUnlock()
		runUnlock()
		unlock()
	}
	defer cleanup()

	// START the guest. `tart run` blocks until the VM stops, so launch it
	// detached; WITHOUT this the boot poll below never sees an IP (the clone
	// was created but never started -> `tart ip` returns "no IP address found"
	// every attempt -> boot_timeout on every kernel verify). This missing
	// start is why the kernel oracle stalled and the whole kernel/IOKit lane
	// was parked.
	if preflight := tartNetworkPreflight(); strings.TrimSpace(preflight) != "" {
		res["tart_network_preflight"] = preflight
	}
	// Name the boot profile in the evidence: an Aqua-scoped negative result is
	// only interpretable if the run says whether the guest had a display.
	res["tart_profile"] = strings.TrimSpace(vmProfile.ID)
	res["tart_graphics"] = vmProfile.Graphics
	guest, runErr := startTartGuest(name, vmProfile.Graphics)
	if runErr != nil {
		res["evidence"] = "tart run start: " + runErr.Error()
		finish(1)
	}
	runProcess = guest.Process()

	// boot
	phase("boot")
	bootWindow := time.Duration(bootSecs.Int()) * time.Second
	bootProbe := waitTartIP(name, bootWindow, tartCmd, time.Sleep, time.Now, guest.Exited)
	booted, bootEvidence := bootProbe.Booted, bootProbe.Evidence
	if !booted && bootProbe.GuestExited {
		// The guest process is GONE, so this is deterministic, not a slow boot.
		// Abort here instead of falling through to the lease ladder below, whose
		// whole premise ("the guest started but never got a lease") is false.
		res["status"] = "guest_start_failed"
		res["pre_target"] = true
		res["evidence"] = bootEvidence
		// Re-run the structured session oracle to classify WHY, rather than
		// substring-matching tart's error text: if the Aqua session went away
		// mid-run, this is the same external `gui-session` resource the
		// pre-clone filter types, not generic VM flake.
		if guiEvidence, absent := verifyVMGUISessionBlocker(); absent {
			res["failure_subtype"] = "gui-session"
			res["blocker_class"] = "external-admission"
			res["evidence"] = bootEvidence + "; " + guiEvidence
		} else {
			res["failure_subtype"] = "tart-vm"
			recordVerifyVMTartSIPOnGuestExec(wantSIP, explicitBase, false)
		}
		finish(1)
	}
	if !booted && bootProbe.ObservedNoLease {
		// DETERMINISTIC, not flake: the guest cloned and started but the host's
		// vmnet DHCP pool never served it a lease, so `tart ip` ANSWERED "no IP
		// address found" during the boot window (typed field, not a substring of
		// the rendered evidence -- a probe killed at the tail of the window used
		// to overwrite that answer and silently skip this whole block).
		// Recorded as boot_timeout -> transient-infra/tart-vm, this reads to the
		// scheduler as flaky infra and every affected lead parks at
		// TARGET_TRIGGER_SENT=0 forever.
		//
		// Self-heal once: force the lease-pool reset the threshold preflight
		// declined to do, restart the guest, and re-poll a single time. The
		// second clone+boot is paid ONLY when the reset actually released
		// leases; on an already-empty pool it cannot help and would just park
		// the lead behind a second full boot deadline. The recovery is one-shot
		// by construction; a surviving failure is a real boot_timeout and says
		// so in the evidence.
		phase("boot-lease-recovery")
		recovery := tartNetworkPreflight("APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1")
		res["tart_dhcp_recovery"] = recovery
		if !tartLeaseResetApplied(recovery) {
			// Nothing was released, so a second clone+boot cannot succeed for a
			// different reason than the first. Paying it costs another full boot
			// deadline and parks the calling lead twice. Fail once, and record
			// that saturation is RULED OUT -- without asserting an unproven
			// bootpd/vmnet fault -- so the next repair looks elsewhere.
			bootEvidence = "dhcp lease-pool reset not applied (" + strings.TrimSpace(lastLine(recovery)) + "); lease-pool saturation ruled out as the cause: " + bootEvidence
		} else {
			_, _ = tartCmd(30, "stop", name)
			guest.Stop()
			retryGuest, retryErr := startTartGuest(name, vmProfile.Graphics)
			if retryErr != nil {
				bootEvidence = "after dhcp lease-pool reset: tart run restart: " + retryErr.Error() + "; " + bootEvidence
			} else {
				guest = retryGuest
				runProcess = retryGuest.Process()
				phase("boot")
				bootProbe = waitTartIP(name, bootWindow, tartCmd, time.Sleep, time.Now, guest.Exited)
				booted = bootProbe.Booted
				bootEvidence = "after dhcp lease-pool reset: " + bootProbe.Evidence
			}
		}
	}
	if !booted {
		res["status"] = "boot_timeout"
		res["evidence"] = bootEvidence
		recordVerifyVMTartSIPOnGuestExec(wantSIP, explicitBase, false)
		finish(1)
	}

	// Environment proof is atomic: an IP-ready guest can return partial Guest Agent output,
	// so do not admit SIP without the matching product version and build from the same probe.
	environmentTimeout := verifyVMGuestEnvironmentTimeout()
	phase("guest-proof")
	sip, environmentReady := waitVerifyVMGuestEnvironment(
		func() string {
			output, err := guestExec(name, 20, "csrutil status; sw_vers -productVersion; sw_vers -buildVersion")
			return verifyVMGuestEnvironmentProbe(output, err)
		},
		environmentTimeout,
		time.Sleep,
		time.Now,
	)
	res["sip"] = strings.TrimSpace(sip)
	if !environmentReady {
		res["status"] = "error"
		res["evidence"] = verifyVMGuestEnvironmentFailureEvidence(environmentTimeout, sip)
		recordVerifyVMTartSIPOnGuestExec(wantSIP, explicitBase, false)
		finish(1)
	}
	res["sip_enabled"] = strings.Contains(strings.ToLower(sip), "integrity protection status: enabled")
	if err := verifyVMGuestSIPState(wantSIP, res["sip_enabled"].(bool)); err != nil {
		res["status"] = "error"
		res["evidence"] = err.Error()
		finish(1)
	}
	guestOS := parseVerifyVMGuestOSProbe(sip)
	res["guest_macos_version"] = guestOS.Version
	res["guest_build"] = guestOS.Build
	expectedGuest := verifyVMExpectedGuestOS(lab, baseName, explicitBase, host)
	if err := verifyVMGuestMatchesExpected(guestOS, expectedGuest); err != nil {
		res["evidence"] = err.Error()
		recordVerifyVMTartSIPOnGuestExec(wantSIP, explicitBase, false)
		finish(1)
	}
	// Booted, exec'd, SIP enabled (verifyVMGuestSIPState above) and the guest
	// matches the expected build: the live SIP-on Tart capability is present.
	// Recorded before any PoC/lead-specific step so a PoC failure never
	// flips it.
	recordVerifyVMTartSIPOnGuestExec(wantSIP, explicitBase, res["sip_enabled"] == true)
	if vmProfile.Graphics {
		proof, ok := verifyVMGuestAquaProof(func(command string) (string, error) {
			return guestExec(name, 20, command)
		})
		res["guest_gui_session"] = proof
		// ok reflects THIS attempt only -- a base that later regresses must
		// flip the measured capability back to 0, so this records every run,
		// not only successes. Without this, the gui-session resource-reprobe
		// and capability-refutation gates had no signal at all and every
		// gui-session park rotted forever (40 real escalations, 40-70+ days
		// stale, incl. CVE-2026-43652 -- see resource_reprobe.go).
		_ = learning.RecordGUISessionAquaCapability(ok, time.Now())
		if !ok {
			res["status"] = "gui_session_absent"
			res["pre_target"] = true
			res["failure_subtype"] = "gui-session"
			res["blocker_class"] = "external-admission"
			res["evidence"] = proof
			finish(1)
		}
	}

	// The lab-resources.yaml contract promises "SIP + Gatekeeper assessments + authenticated
	// root enabled" for SIP-on bases, but the base image can drift (or ship with assessments
	// disabled). A Gatekeeper/quarantine/launchservices bypass cannot be verified with
	// assessments disabled, so restore the contract before running the trigger.
	maybeRestoreGatekeeperInGuest(res, name, guestExec)

	// push PoC, build, run
	if *poc != "" {
		if out, err := guestPushFile(name, 60, guestPoCPath, pocData); err != nil {
			res["evidence"] = verifyVMOutputErrorEvidence("push poc", out, err)
			finish(1)
		}
	}
	if guestObserverTriggerPath != "" {
		if out, err := guestPushFile(name, 60, guestObserverTriggerPath, boundedObserverTriggerData); err != nil {
			res["evidence"] = verifyVMOutputErrorEvidence("push bounded observer trigger", out, err)
			finish(1)
		}
		if out, err := guestExec(name, 30, "chmod +x "+shellQuote(guestObserverTriggerPath)); err != nil {
			res["evidence"] = verifyVMOutputErrorEvidence("chmod bounded observer trigger", out, err)
			finish(1)
		}
	}
	if expandedBuild != "" {
		if out, err := guestExec(name, 120, verifyVMBuildCommand(expandedBuild)); err != nil {
			res["status"] = "build_failed"
			res["evidence"] = out
			finish(1)
		}
	}

	// Snapshot pre-existing crash reports BEFORE the trigger. Set-difference against this is the
	// only corroboration a distinct-victim crash can offer: the victim is a different process, so
	// the harness's own exit status stays clean and `crashSignal` is empty.
	ipsBaseline, ipsBaselineOK := verifyVMIPSBaseline(name, guestExec)
	res["ips_baseline_ok"] = ipsBaselineOK
	res["ips_baseline_count"] = len(ipsBaseline)
	panicBaseline, panicBaselineOK := verifyVMPanicBaseline(name, guestExec)
	res["panic_baseline_ok"] = panicBaselineOK
	res["panic_baseline_count"] = len(panicBaseline)

	res["target_trigger_sent"] = true
	phase("target")
	if vmProfile.Graphics && !*smoke {
		runCommand = verifyVMGUIUserCommand(runCommand)
		expandedControl = verifyVMGUIUserCommand(expandedControl)
		res["run_as_gui_user"] = true
	}
	runOut, runErr := guestExec(name, runSecs.Int(), runCommand)
	if *smoke && vmProfile.Graphics {
		runOut = verifyVMResultString(res, "guest_gui_session") + "\n" + runOut
	}
	res["run_output"] = lastN(runOut, 1500)
	if rawPath, rawSHA, ok := persistVerifyVMRunOutput(name, runOut); ok {
		res["run_output_path"] = rawPath
		res["run_output_sha256"] = rawSHA
		res["run_output_bytes"] = len(runOut)
	}

	// Signal-truth: memory-safety fault shows exit 128+signal (rc=132..139) or shell's
	// "Bus error / Segmentation fault / Abort trap / Illegal instruction / Trace" line.
	// ReportCrash writes .ips asynchronously, so exit signal still ground truth even if
	// the .ips lands after the command window.
	sig := crashSignal(runOut)
	res["crash_signal"] = sig

	// PAYLOAD-vs-CONTROL differential (#1, the exact WebKit hole): if the payload produced a
	// crash signal and a benign control command was provided, run the control through the SAME
	// guest. If it emits the SAME crash signal, the "crash" is ENVIRONMENTAL (e.g. a GUI/WebKit
	// child tearing down in the headless VM — the WebContent false positive), not payload-caused.
	// Flag it so the status switch downgrades it below any .ips that happens to be in the window.
	controlAlsoCrashed := false
	if expandedControl != "" && sig != "" {
		if cout, _ := guestExec(name, runSecs.Int(), expandedControl); crashSignal(cout) == sig {
			controlAlsoCrashed = true
			res["control_also_crashed"] = true
		}
	}

	// collect + triage guest crash report (retry: give ReportCrash a moment)
	var rep ips.Report
	ipsPostTrigger := false
	adoptedGuestIPS := ""
	for attempt := 0; attempt < 3; attempt++ {
		ipsList, _ := guestExec(name, 30, `find ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports -name '*.ips' -mmin -10 2>/dev/null | tail -5`)
		found := false
		for _, ln := range strings.Split(strings.TrimSpace(ipsList), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasSuffix(ln, ".ips") {
				continue
			}
			// A report that already existed before the trigger proves nothing about this run.
			// Skip it outright so it can neither be adopted nor mistaken for post-trigger evidence.
			if ipsBaselineOK && ipsBaseline[ln] {
				continue
			}
			txt, copied := readVerifyVMDiagnostic(name, ln, guestExec)
			if !copied {
				continue // failed/empty copy-out is not a usable artifact; try the next report
			}
			cand := ips.Parse(txt)
			// DiagnosticReports also contains JetsamEvent and other non-crash IPS files.
			// Preserve them for diagnosis, but never let their timestamp prove a crash.
			if !verifyVMCrashIPS(cand) {
				evDir := filepath.Join("work", "verify-vm-evidence")
				if os.MkdirAll(evDir, 0o755) == nil {
					evPath := filepath.Join(evDir, name+"_"+filepath.Base(ln))
					if os.WriteFile(evPath, []byte(txt), 0o644) == nil {
						res["diagnostic_ips"] = evPath
					}
				}
				continue
			}
			// CORRELATE the .ips to the claimed leaf (SEV4): the find window (-mmin 10) can
			// surface a stray unrelated crash or an environmental teardown; adopting the first
			// one lets a crash in function Y prove a bug claimed in X. When the caller passes
			// -expect-fn, require the faulting function to contain it before adopting the .ips.
			if *expectFn != "" && !strings.Contains(strings.ToLower(cand.FaultingFn), strings.ToLower(*expectFn)) {
				continue
			}
			// PERSIST the raw .ips out of the throwaway guest BEFORE it is deleted, so the
			// Gate-0 artifact survives, can be attached to a submission ZIP, and re-triaged
			// with `appleworm-mem triage -ips`. ipsFound / status / Artifact are computed from the
			// PERSISTED HOST path (res["evidence"]), NEVER the ephemeral guest path — a guest
			// path whose copy-out was empty must not count as a captured artifact (SEV5).
			evDir := filepath.Join("work", "verify-vm-evidence")
			if os.MkdirAll(evDir, 0o755) != nil {
				continue
			}
			evPath := filepath.Join(evDir, name+"_"+filepath.Base(ln))
			if os.WriteFile(evPath, []byte(txt), 0o644) != nil {
				continue
			}
			rep = cand
			adoptedGuestIPS = ln
			// Provable post-trigger provenance: absent from the baseline AND the baseline probe
			// succeeded. A failed probe FAILS CLOSED — unreadable is unobservable, not empty.
			ipsPostTrigger = ipsBaselineOK
			res["ips"] = evPath // the DURABLE host path (exists), not the guest path
			res["evidence"] = evPath
			res["ips_post_trigger"] = ipsPostTrigger
			found = true
			break
		}
		if found || sig == "" {
			break
		}
		time.Sleep(4 * time.Second)
	}
	res["faulting_fn"] = rep.FaultingFn
	res["far"] = rep.FAR

	// Symmetric payload-vs-control differential for the distinct-victim path. When the harness
	// exits clean the post-trigger .ips is the ONLY corroboration, so it gets the SAME
	// environmental check the crash-signal path already gets: run the benign control through the
	// same guest and see whether the same victim faults again on its own. Without this, widening
	// admission would re-open the WebContent-teardown false-positive class on a new axis.
	if sig == "" && ipsPostTrigger && expandedControl != "" && !controlAlsoCrashed {
		_, _ = guestExec(name, runSecs.Int(), expandedControl)
		clist, _ := guestExec(name, 30, `find ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports -name '*.ips' -mmin -10 2>/dev/null | tail -5`)
		for _, ln := range strings.Split(strings.TrimSpace(clist), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasSuffix(ln, ".ips") || ln == adoptedGuestIPS || ipsBaseline[ln] {
				continue
			}
			ctxt, copied := readVerifyVMDiagnostic(name, ln, guestExec)
			if !copied {
				continue
			}
			if cand := ips.Parse(ctxt); verifyVMControlCrashIPS(cand, rep.Proc) {
				controlAlsoCrashed = true
				res["control_also_crashed"] = true
				break
			}
		}
	}

	// KERNEL-PANIC capture. When no userspace .ips was adopted, the PoC may have PANICKED the
	// kernel — the oracle's PRIMARY success signal. Without this a panic is indistinguishable
	// from an infra error, misclassified run_error/transient-infra and retried as noise (ledger:
	// kernel PoCs ended error 19x vs crashed 2x — real panics were never captured).
	//
	// The probe is keyed on captured evidence, NOT on guest reachability: an XNU panic in an
	// Apple-silicon guest normally AUTO-REBOOTS, so the guest answers `echo vmok` again by the
	// time the run deadline expires, and XNU materialises the .panic report on exactly that
	// next boot. Reading it costs one bounded `find`; skipping it cost a reproducible whole-
	// kernel death its entire Gate-0 artifact. The expensive stop/run recovery below still runs
	// only for a guest that never came back on its own.
	panicFound, guestWedged := false, false
	if verifyVMPanicProbeNeeded(rep.FaultingFn) {
		reachable := true
		if _, qerr := guestExec(name, 8, "echo vmok"); qerr != nil {
			res["guest_unreachable"] = true
			reachable = waitGuestReachable(name, 90)
			if !reachable { // wedged (panic without auto-reboot / hang) -> force a reboot to read the log
				_, _ = tartCmd(30, "stop", name)
				resume := exec.Command("tart", tartRunArgs(name, vmProfile.Graphics)...)
				_ = resume.Start()
				reachable = waitGuestReachable(name, 120)
			}
		}
		if reachable {
			plist, _ := guestExec(name, 30, verifyVMPanicFindCommand)
			paths := verifyVMAdoptablePanicPaths(plist, panicBaseline, panicBaselineOK)
			if evPath, prep, ok := collectVerifyVMPanic(name, paths, guestExec); ok {
				rep = prep
				res["ips"] = evPath // durable host path, not the ephemeral guest path (SEV5)
				res["evidence"] = evPath
				res["faulting_fn"] = rep.FaultingFn
				res["far"] = rep.FAR
				res["panic_post_trigger"] = panicBaselineOK
				panicFound = true
			}
		} else {
			guestWedged = true // never recovered — a panic/hang that did not auto-reboot
		}
	}

	ipsFound := rep.FaultingFn != "" || strings.HasSuffix(strings.TrimSpace(fmt.Sprint(res["ips"])), ".ips")
	status, verdict := verifyVMTerminalStatus(verifyVMCrashInputs{
		PanicFound:         panicFound,
		ControlAlsoCrashed: controlAlsoCrashed,
		CrashSignal:        sig,
		IPSFound:           ipsFound,
		IPSPostTrigger:     ipsPostTrigger,
		SelfHarness:        rep.SelfHarness,
		Verdict:            rep.Verdict,
		GuestWedged:        guestWedged,
		RunFailed:          runErr != nil,
	})
	switch {
	case status != "":
		res["status"] = status
		res["verdict"] = verdict
	case runErr != nil:
		st, subtype := verifyVMRunFailure(runErr)
		res["status"] = st
		// A deadline with a guest JetsamEvent means the guest stayed alive and ran out of
		// memory: not a wedge or panic, so the panic probe is correctly empty. Type it so the
		// stall is not misread as a missing panic capture.
		if verifyVMDiagnosticIsJetsam(fmt.Sprint(res["diagnostic_ips"])) {
			res["guest_jetsam"] = true
		}
		if subtype != "" {
			res["failure_subtype"] = subtype
		}
		res["run_error"] = runErr.Error()
	default:
		res["status"] = "completed_no_crash"
	}

	finish(0)
}

func verifyVMGUIBaseAdmission(lab labresources.Resources, baseName string, graphics bool) error {
	if !graphics {
		return nil
	}
	// Dynamic live-host bases are rebuilt on every run and have no persisted
	// aqua_verified bit. The real admission decision is the post-boot guest
	// probe in verifyVMGuestAquaProof, so skip the static pre-boot gate.
	if lab.UsesDynamicManagedSIPBases() {
		return nil
	}
	for _, base := range lab.Tart.Bases {
		if base.Name == baseName {
			if base.AquaVerified {
				return nil
			}
			return fmt.Errorf("Tart base %s has no verified guest Aqua session (tart.bases aqua_verified=false); rebuild and prove auto-login before GUI verification", baseName)
		}
	}
	return fmt.Errorf("Tart base %s has no tart.bases Aqua verification record", baseName)
}

// tartBootFailedForMissingLease separates the deterministic "the host's vmnet
// DHCP pool never served this guest a lease" condition from a genuinely slow
// boot. Only the former is self-healable by resetting the lease pool, so only
// the former may set tartBootProbe.ObservedNoLease and trigger the one-shot
// recovery retry.
//
// It is applied to a single CONCLUSIVE `tart ip` answer, never to the composed
// evidence string: the evidence also carries probe-transport failures and a
// recovery prefix, and re-deriving the class from that prose is exactly how a
// killed probe used to suppress the self-heal.
func tartBootFailedForMissingLease(answer string) bool {
	return strings.Contains(strings.ToLower(answer), "no ip address found")
}

// tartLeaseResetApplied reads the preflight's structured `reset=` token. A
// forced reset on an already-empty pool releases nothing, so it is reported as
// reset=skipped-empty-pool and must not buy a second clone+boot deadline.
func tartLeaseResetApplied(preflight string) bool {
	return strings.Contains(preflight, "reset=applied")
}

// lastLine returns the final non-empty line of multi-line tool output, so the
// run record carries the preflight's verdict rather than its whole transcript.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return lines[i]
		}
	}
	return ""
}

func tartNetworkPreflight(extraEnv ...string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if strings.TrimSpace(os.Getenv("APPLEWORM_TART_NETWORK_PREFLIGHT")) == "0" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	script := tartNetworkPreflightShell()
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text + "\n" + err.Error()
		}
		return err.Error()
	}
	return text
}

func tartNetworkPreflightShell() string {
	// Body is kept byte-identical with scripts/tart-network-preflight.sh (below the
	// wrapper); TestTartNetworkPreflightShellMatchesRepoScript fails on drift.
	return `set -u
if [ "$(uname -s 2>/dev/null || true)" != "Darwin" ]; then exit 0; fi
LAUNCHCTL="${APPLEWORM_TART_NETWORK_PREFLIGHT_LAUNCHCTL:-launchctl}"
PGREP="${APPLEWORM_TART_NETWORK_PREFLIGHT_PGREP:-pgrep}"
PKILL="${APPLEWORM_TART_NETWORK_PREFLIGHT_PKILL:-pkill}"
SUDO="${APPLEWORM_TART_NETWORK_PREFLIGHT_SUDO-sudo -n}"
LEASE_FILE="${APPLEWORM_TART_DHCP_LEASE_FILE:-/var/db/dhcpd_leases}"
FORCE_RESET="${APPLEWORM_TART_DHCP_LEASE_FORCE_RESET:-0}"
sudo_run() { if [ -z "$SUDO" ]; then "$@"; else $SUDO "$@"; fi; }
if command -v "$LAUNCHCTL" >/dev/null 2>&1; then
  sudo_run "$LAUNCHCTL" disable system/homebrew.mxcl.socket_vmnet >/dev/null 2>&1 || true
  sudo_run "$LAUNCHCTL" bootout system /Library/LaunchDaemons/homebrew.mxcl.socket_vmnet.plist >/dev/null 2>&1 || true
  sudo_run "$LAUNCHCTL" enable system/com.apple.bootpd >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: bootpd enabled; socket_vmnet disabled"
fi
if command -v "$PGREP" >/dev/null 2>&1 && "$PGREP" -fq socket_vmnet >/dev/null 2>&1; then
  sudo_run "$PKILL" -f socket_vmnet >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: stopped running socket_vmnet"
fi
lease_count=0
pool_subnet=""
if [ -r "$LEASE_FILE" ]; then
  lease_count="$(grep -c 'ip_address=' "$LEASE_FILE" 2>/dev/null || true)"
  pool_subnet="$(grep -o 'ip_address=[0-9][0-9.]*' "$LEASE_FILE" 2>/dev/null | sed -e 's/^ip_address=//' -e 's/\.[0-9]*$//' | sort | uniq -c | sort -rn | head -1 | awk '{print $2}')"
fi
case "$lease_count" in ''|*[!0-9]*) lease_count=0 ;; esac
# The pool is DERIVED, never a calibrated constant: vmnet shared serves one IPv4
# /24 per host, so usable = 256 minus network, broadcast, and the host gateway.
# Reset at 80% occupancy, well below the point where bootpd stops serving a new
# guest -- a static 240 reported healthy at 212 leases while every guest failed
# with "no IP address found" (runtime-host.example, 27.0/26A5425a, 2026-09-03).
pool_usable=0
pool_desc="unknown"
if [ -n "$pool_subnet" ]; then
  pool_usable=253
  pool_desc="${pool_subnet}.0/24"
fi
if [ "$pool_usable" -gt 0 ]; then
  derived_threshold=$(( pool_usable * 80 / 100 ))
else
  derived_threshold=0
fi
LEASE_THRESHOLD="${APPLEWORM_TART_DHCP_LEASE_RESET_THRESHOLD:-$derived_threshold}"
case "$LEASE_THRESHOLD" in ''|*[!0-9]*) LEASE_THRESHOLD="$derived_threshold" ;; esac
if [ "$LEASE_THRESHOLD" -le 0 ]; then LEASE_THRESHOLD=240; fi
# A reset RELEASES held leases. With zero leases held there is nothing to release,
# so a forced reset cannot change the outcome -- it only writes another empty
# backup and kills bootpd. On runtime-host.example the lease file did not exist at all
# after 02:40 on 2026-09-03, and every later forced reset was a pure no-op that
# still bought verify-vm a second full clone+boot deadline. Emit a structured
# reset= token so callers gate on the applied/skipped fact instead of prose.
if [ "$lease_count" -eq 0 ] && { [ "$FORCE_RESET" = "1" ] || [ "$lease_count" -ge "$LEASE_THRESHOLD" ]; }; then
  printf '%s\n' "tart-network-preflight: DHCP lease reset skipped, pool already empty count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=skipped-empty-pool"
elif [ "$FORCE_RESET" = "1" ] || [ "$lease_count" -ge "$LEASE_THRESHOLD" ]; then
  if [ "$FORCE_RESET" = "1" ]; then reason="forced"; else reason="saturated"; fi
  backup="${LEASE_FILE}.appleworm-backup.$(date +%Y%m%d%H%M%S)"
  sudo_run cp "$LEASE_FILE" "$backup" >/dev/null 2>&1 || true
  sudo_run rm -f "$LEASE_FILE" >/dev/null 2>&1 || true
  sudo_run "$PKILL" bootpd >/dev/null 2>&1 || true
  printf '%s\n' "tart-network-preflight: reset $reason DHCP leases count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=applied backup=$backup"
else
  printf '%s\n' "tart-network-preflight: DHCP leases count=$lease_count threshold=$LEASE_THRESHOLD pool=$pool_desc usable=$pool_usable reset=none"
fi`
}

// onceFinisher makes a terminal finish path fire exactly once. The signal closer and
// the main flow race by construction, and the feedback ledger must end up with one
// observation per action, never two and never zero.
func onceFinisher(fn func(int)) func(int) {
	var once sync.Once
	return func(code int) {
		once.Do(func() { fn(code) })
	}
}

// verifyVMSignalTermination stamps the result map for an asynchronous kill so the
// paired observation reports what actually happened (the hunter or launchd tore the
// verifier down mid-run) instead of leaving the action for the doctor watchdog to
// close with an invented transient-infra guess 45+ minutes later.
func verifyVMSignalTermination(res map[string]any, sig string) {
	if res == nil {
		return
	}
	if verifyVMResultString(res, "status") == "" {
		res["status"] = "run_error"
	}
	res["terminated_by_signal"] = sig
	res["failure_subtype"] = "harness-signal"
	if res["target_trigger_sent"] != true {
		res["pre_target"] = true
	}
	res["evidence"] = strings.TrimSpace(fmt.Sprintf(
		"verify-vm terminated by %s before writing its own observation; %s",
		sig, verifyVMResultString(res, "evidence"),
	))
}

// installVerifyVMSignalCloser wires SIGINT/SIGTERM to the idempotent finish path so
// the feedback action armed just above always gets its paired observation. Returns a
// stop function for the normal (unsignalled) exit path.
func installVerifyVMSignalCloser(res map[string]any, finish func(int)) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case sig := <-ch:
			verifyVMSignalTermination(res, sig.String())
			finish(1)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func finishVerifyVMRun(base, poc, run string, res map[string]any, code int, emit func(), cleanup func(), exit func(int)) {
	if cleanup != nil {
		cleanup()
	}
	recordVerifyVMFeedback(base, poc, run, res)
	if emit != nil {
		emit()
	}
	exit(code)
}

func cleanupVerifyVMClone(keep bool, name string, killRunProcess func(), tart func(int, ...string) (string, error)) error {
	if keep || strings.TrimSpace(name) == "" || tart == nil {
		return nil
	}
	if killRunProcess != nil {
		killRunProcess()
	}
	var lastErr error
	var lastOut string
	for attempt := 0; attempt < 2; attempt++ {
		if out, err := tart(30, "stop", name); err == nil {
			lastErr = nil
			break
		} else {
			lastOut, lastErr = out, err
		}
	}
	stopFailure := ""
	if lastErr != nil {
		stopFailure = fmt.Sprintf("stop=%s%s; ", strings.TrimSpace(lastOut), lastErr)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if out, err := tart(60, "delete", name); err == nil {
			return nil
		} else {
			lastOut, lastErr = out, err
		}
	}
	return fmt.Errorf("cleanup clone %s failed: %sdelete=%s%s", name, stopFailure, strings.TrimSpace(lastOut), lastErr)
}

// tartBootProbe is the STRUCTURED outcome of the boot poll.
//
// The boot poll calls `tart ip` with a short per-call timeout, so on a loaded
// host the probe process itself is killed before it answers and returns empty
// output with `signal: killed`. That is an inconclusive TRANSPORT failure, not
// tart's verdict on the guest. The previous code kept a single `lastEvidence`
// string, so one killed probe at the tail of the window overwrote tart's own
// conclusive "no IP address found" answer -- and the lease-pool self-heal, which
// is gated on that class, could never fire. 68 of 106 recorded boot_timeout rows
// carry `evidence=signal: killed`, including two runs on 2026-09-03 (03:49,
// 04:07, runtime-host.example 27.0/26A5425a) that met every self-heal precondition and
// were skipped. The scheduler then sees an evidence string that names no class
// and parks the lead at transient-infra/tart-vm.
//
// So the class is carried in a typed field, never re-derived by substring-
// matching the rendered evidence.
type tartBootProbe struct {
	Booted bool
	// Answer is the last CONCLUSIVE `tart ip` output (tart's own words).
	Answer string
	// ObservedNoLease is true only when tart itself answered "no IP address
	// found" at least once. It is the sole admission gate for the destructive
	// one-shot lease-pool reset, so it may never be inferred from a probe that
	// did not answer.
	ObservedNoLease bool
	Probes          int
	// Inconclusive counts probes that produced no output (killed by our own
	// per-call timeout, or an empty answer). Host contention, not a verdict.
	Inconclusive int
	LastProbeErr string
	Evidence     string
	// GuestExited is true when the process `tart run` spawned terminated before
	// the boot deadline. It is a HARD abort condition, not a probe result: a
	// guest that is no longer running can never acquire a DHCP lease, so every
	// remaining second of the boot window (and the one-shot lease-pool reset
	// gated on ObservedNoLease) is provably wasted.
	//
	// Before this field existed the boot oracle observed only "did `tart ip`
	// answer with an address", never "is the guest still alive and what did tart
	// say". Every DETERMINISTIC guest-start failure -- a VZ security error, a
	// corrupt base, a missing Aqua session -- was therefore indistinguishable
	// from a slow boot, was recorded as boot_timeout -> transient-infra, and
	// re-ran identically on the next lease.
	GuestExited bool
	// GuestExit carries tart's own stdout/stderr for that exit. It is evidence
	// only; nothing routes on its text.
	GuestExit string
}

// waitTartIP polls for the guest's address until the boot deadline.
//
// guestExit is the LIVENESS oracle for the process `tart run` spawned; it
// returns tart's captured output and true once that process is gone. It may be
// nil (tests, or a caller that does not own the guest process), in which case
// the poll degrades to the address-only behaviour it had before.
// tartGuestRun owns the `tart run` child process, its captured output, and its
// exit status.
//
// The boot path used to call exec.Cmd.Start() and drop the handle: stdout and
// stderr were never wired up and Wait() was never observed, so `tart run`
// exiting rc=1 in under a second looked exactly like a guest that was still
// booting. The error string that names the exact fault was discarded and
// replaced by a full boot deadline ending in "no IP address found, is your VM
// running?".
type tartGuestRun struct {
	cmd  *exec.Cmd
	out  *cappedSyncBuffer
	done chan error

	mu       sync.Mutex
	finished bool
	waitErr  error
}

// cappedSyncBuffer collects a bounded prefix of a child's output. Bounded
// because tart output is evidence, not a log sink; synchronised because the
// exec goroutine writes it while the boot poll reads it.
type cappedSyncBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (c *cappedSyncBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.limit - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	// Report a full write regardless: a truncated evidence buffer must never
	// give the child an I/O error and change its behaviour.
	return len(p), nil
}

func (c *cappedSyncBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

const tartGuestRunOutputLimit = 8192

// tartRunArgs is the ONLY place that decides whether a guest boots with a
// display. Every `tart run` the verify lane spawns goes through it, so a new
// call site cannot silently reintroduce a hardcoded --no-graphics.
//
// Why it matters: Virtualization.framework gives a headless guest no display,
// loginwindow never completes auto-login, and `gui/501` does not exist. Every
// victim declared LimitLoadToSessionType=Aqua -- QuickLook/ExtensionKit hosts,
// LaunchServices GUI targets -- is then unreachable SIP-on, and the lead reads
// that as a code wall instead of a missing session. The graphics decision comes
// from the resolved lab-resources profile, never from a literal here.
func tartRunArgs(name string, graphics bool) []string {
	args := []string{"run", name}
	if !graphics {
		args = append(args, "--no-graphics")
	}
	return args
}

// resolveTartVMProfile picks the boot profile for this run. An empty id means
// the configured default profile. An unknown id is FATAL rather than a silent
// fallback to headless: a gui-victim lead that quietly got a session-less guest
// would record a false negative for the victim instead of a config error.
func resolveTartVMProfile(lab labresources.Resources, id string) (labresources.TartVMProfile, error) {
	profiles := lab.TartVMProfiles()
	id = strings.TrimSpace(id)
	if id == "" {
		for _, profile := range profiles {
			if profile.Default {
				return profile, nil
			}
		}
		return labresources.TartVMProfile{}, errors.New("lab-resources tart.profiles marks no default profile")
	}
	if profile, ok := lab.TartVMProfile(id); ok {
		return profile, nil
	}
	ids := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		ids = append(ids, strings.TrimSpace(profile.ID))
	}
	return labresources.TartVMProfile{}, fmt.Errorf("unknown tart profile %q; lab-resources configures: %s", id, strings.Join(ids, ","))
}

// startTartGuest launches the guest with its output captured and its exit
// observed on a channel.
func startTartGuest(name string, graphics bool) (*tartGuestRun, error) {
	cmd := exec.Command("tart", tartRunArgs(name, graphics)...)
	out := &cappedSyncBuffer{limit: tartGuestRunOutputLimit}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	g := &tartGuestRun{cmd: cmd, out: out, done: make(chan error, 1)}
	go func() { g.done <- cmd.Wait() }()
	return g, nil
}

func (g *tartGuestRun) Process() *os.Process {
	if g == nil || g.cmd == nil {
		return nil
	}
	return g.cmd.Process
}

// Exited is the liveness oracle handed to waitTartIP. It is non-blocking and
// latched: the exit status is read from the channel at most once, so repeated
// polls keep answering after the first observation.
func (g *tartGuestRun) Exited() (string, bool) {
	if g == nil {
		return "", false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.finished {
		select {
		case err := <-g.done:
			g.finished = true
			g.waitErr = err
		default:
			return "", false
		}
	}
	status := "rc=0"
	if g.waitErr != nil {
		status = g.waitErr.Error()
	}
	evidence := "tart run " + status
	if captured := strings.TrimSpace(g.out.String()); captured != "" {
		evidence += "; " + strings.Join(strings.Fields(captured), " ")
	}
	return evidence, true
}

// Stop kills the guest and reaps the wait goroutine so a restart does not leave
// a second Wait() racing the first.
func (g *tartGuestRun) Stop() {
	if g == nil {
		return
	}
	if p := g.Process(); p != nil {
		_ = p.Kill()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished {
		return
	}
	select {
	case err := <-g.done:
		g.finished = true
		g.waitErr = err
	case <-time.After(10 * time.Second):
	}
}

// verifyVMGUISessionEvidence is the CHEAP FILTER for the prerequisite
// Virtualization.framework needs before any clone is worth paying for.
//
// VZ mints a per-VM host key against the invoking user's Aqua/GUI session. With
// no such session `tart run` fails in under a second with
// VZErrorDomain Code=-9 / "Failed to get current host key", and NO guest ever
// starts -- bridge100 never comes up and bootpd is never asked for a lease.
// Probing it costs milliseconds; discovering it downstream costs a clone plus a
// full boot deadline, and (before this gate) a second one in lease recovery.
//
// Both oracles are structured commands, never a substring of a rendered error.
// Returns evidence and true only when the session is provably ABSENT; an
// unavailable probe is not treated as absence.
func verifyVMGUISessionEvidence(uid string, consoleOwner func() (string, error), guiDomain func(string) error, invoker string) (string, bool) {
	if consoleOwner == nil || guiDomain == nil || strings.TrimSpace(uid) == "" || strings.TrimSpace(invoker) == "" {
		return "", false
	}
	owner, err := consoleOwner()
	if err != nil {
		// The probe itself failed; that is not proof the session is absent.
		return "", false
	}
	owner = strings.TrimSpace(owner)
	domainErr := guiDomain(uid)
	if owner == strings.TrimSpace(invoker) && domainErr == nil {
		return "", false
	}
	domainState := "rc=0"
	if domainErr != nil {
		domainState = domainErr.Error()
	}
	return fmt.Sprintf(
		"Aqua/GUI session absent for uid=%s: /dev/console owner=%q want=%q; launchctl print gui/%s %s; "+
			"Virtualization.framework cannot mint a host key without it, so `tart run` would fail before any guest starts",
		uid, owner, strings.TrimSpace(invoker), uid, domainState,
	), true
}

// verifyVMGUISessionBlocker runs verifyVMGUISessionEvidence against the live host.
func verifyVMGUISessionBlocker() (string, bool) {
	if runtime.GOOS != "darwin" {
		return "", false
	}
	if os.Getenv("APPLEWORM_VERIFY_VM_SKIP_GUI_SESSION_PREFLIGHT") == "1" {
		return "", false
	}
	uid := strconv.Itoa(os.Getuid())
	invoker := strings.TrimSpace(os.Getenv("USER"))
	if invoker == "" {
		return "", false
	}
	return verifyVMGUISessionEvidence(
		uid,
		func() (string, error) {
			out, err := exec.Command("stat", "-f", "%Su", "/dev/console").Output()
			return string(out), err
		},
		func(u string) error {
			return exec.Command("launchctl", "print", "gui/"+u).Run()
		},
		invoker,
	)
}

// verifyVMGUIUserCommand wraps a trigger/control command so it runs as the
// guest's console (Aqua) user inside that user's GUI launchd domain instead of
// the root setup channel. Without it a gui-victim WebKit/WebContent crash IPS
// records userID=0 even though a genuine uid-501 session exists, which is a
// weaker default-runtime story than a normal-user crash.
func verifyVMGUIUserCommand(command string) string {
	if strings.TrimSpace(command) == "" {
		return command
	}
	return "owner=$(stat -f %Su /dev/console) && uid=$(id -u \"$owner\") && " +
		"launchctl asuser \"$uid\" sudo -u \"$owner\" /bin/sh -c " + shellQuote(command)
}

// verifyVMGuestAquaProof admits a graphics guest only after its own console
// user and launchd GUI domain are visible. The host preflight cannot prove
// this: a booted VM can still be sitting at loginwindow with console=root.
func verifyVMGuestAquaProof(run func(string) (string, error)) (string, bool) {
	const command = "owner=$(stat -f %Su /dev/console) || exit 1; uid=$(id -u \"$owner\") || exit 1; printf 'APPLEWORM_GUI_OWNER=%s\\nAPPLEWORM_GUI_UID=%s\\n' \"$owner\" \"$uid\"; if launchctl print gui/$uid >/dev/null 2>&1; then echo APPLEWORM_GUI_DOMAIN=ok; else echo APPLEWORM_GUI_DOMAIN=missing; fi"
	out, err := run(command)
	proof := strings.TrimSpace(out)
	if err != nil {
		return proof + "; guest Aqua probe failed: " + err.Error(), false
	}
	fields := map[string]string{}
	for _, line := range strings.Split(proof, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(parts) == 2 {
			fields[parts[0]] = parts[1]
		}
	}
	uid, uidErr := strconv.Atoi(fields["APPLEWORM_GUI_UID"])
	return proof, fields["APPLEWORM_GUI_OWNER"] != "" && fields["APPLEWORM_GUI_OWNER"] != "root" && uidErr == nil && uid > 0 && fields["APPLEWORM_GUI_DOMAIN"] == "ok"
}

func waitTartIP(name string, boot time.Duration, tart func(int, ...string) (string, error), sleep func(time.Duration), now func() time.Time, guestExit func() (string, bool)) tartBootProbe {
	if tart == nil {
		return tartBootProbe{Evidence: "missing tart command"}
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	if now == nil {
		now = time.Now
	}
	if boot <= 0 {
		return tartBootProbe{Evidence: "boot timeout must be positive"}
	}
	deadline := now().Add(boot)
	probe := tartBootProbe{}
	for now().Before(deadline) {
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			break
		}
		perCall := 5 * time.Second
		if remaining < perCall {
			perCall = remaining
		}
		secs := int((perCall + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		if guestExit != nil {
			if exitEvidence, gone := guestExit(); gone {
				probe.GuestExited = true
				probe.GuestExit = exitEvidence
				probe.Evidence = renderTartBootEvidence(probe)
				return probe
			}
		}
		out, err := tart(secs, "ip", name)
		trimmed := strings.TrimSpace(out)
		probe.Probes++
		if trimmed != "" {
			// Conclusive: tart answered. Classify the answer itself, never the
			// composed evidence string.
			probe.Answer = trimmed
			if tartBootFailedForMissingLease(trimmed) {
				probe.ObservedNoLease = true
			}
		} else {
			probe.Inconclusive++
			if err != nil {
				probe.LastProbeErr = err.Error()
			} else {
				probe.LastProbeErr = "empty tart ip output"
			}
		}
		if err == nil && trimmed != "" {
			probe.Booted = true
			probe.Evidence = trimmed
			return probe
		}
		remaining = deadline.Sub(now())
		if remaining <= 0 {
			break
		}
		pause := 3 * time.Second
		if remaining < pause {
			pause = remaining
		}
		if pause > 0 {
			sleep(pause)
		}
	}
	if guestExit != nil {
		if exitEvidence, gone := guestExit(); gone {
			probe.GuestExited = true
			probe.GuestExit = exitEvidence
		}
	}
	probe.Evidence = renderTartBootEvidence(probe)
	return probe
}

// renderTartBootEvidence keeps a conclusive `tart ip` answer as the headline and
// demotes probe-transport failures to an annotation, so host contention stays
// visible without erasing the failure class.
//
// When NO probe ever answered it says exactly that and deliberately does NOT
// synthesise "no IP address found": that string authorises wiping the host's
// DHCP lease pool and may never be inferred from zero observations.
func renderTartBootEvidence(p tartBootProbe) string {
	switch {
	case p.GuestExited:
		// tart's own words about why the guest died outrank any `tart ip`
		// answer: the address probe is downstream of a process that is gone.
		detail := strings.TrimSpace(p.GuestExit)
		if detail == "" {
			detail = "no tart run output captured"
		}
		return "guest process exited before boot: " + detail
	case p.Answer != "" && p.Inconclusive > 0:
		return fmt.Sprintf("%s (%d/%d tart ip probe(s) inconclusive: %s)", p.Answer, p.Inconclusive, p.Probes, p.LastProbeErr)
	case p.Answer != "":
		return p.Answer
	case p.Probes == 0:
		return "boot deadline elapsed before any tart ip probe"
	default:
		return fmt.Sprintf("tart ip never answered: %d/%d probe(s) inconclusive: %s", p.Inconclusive, p.Probes, p.LastProbeErr)
	}
}

func cloneTartVMWithRetry(baseName, name string, tart func(int, ...string) (string, error), sleep func(time.Duration)) (string, error, int) {
	if tart == nil {
		return "", fmt.Errorf("missing tart command"), 0
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	maxAttempts := 3
	var cloneOut string
	var cloneErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// A clone queued behind the guard's global lock must not be killed before
		// the guard's stale-steal ceiling; that path produced `signal: killed`.
		if cloneOut, cloneErr = tart(300, "clone", baseName, name); cloneErr == nil {
			return cloneOut, nil, attempt
		}
		_, _ = tart(30, "delete", name) // remove a partial clone before retrying
		if attempt == maxAttempts && isTartCloneUtimesEPERM(cloneOut, cloneErr) && maxAttempts < 6 {
			maxAttempts = 6
		}
		if attempt >= maxAttempts {
			return cloneOut, cloneErr, attempt
		}
		sleep(verifyVMCloneRetryBackoff(attempt))
	}
	return cloneOut, cloneErr, maxAttempts
}

func isTartCloneUtimesEPERM(out string, err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(out + " " + err.Error())
	return strings.Contains(text, "utimes") && (strings.Contains(text, "operation not permitted") || strings.Contains(text, "eperm"))
}

func verifyVMCloneRetryBackoff(failedAttempt int) time.Duration {
	switch {
	case failedAttempt <= 0:
		return 0
	case failedAttempt <= 2:
		return time.Duration(2*failedAttempt) * time.Second
	case failedAttempt == 3:
		return 10 * time.Second
	case failedAttempt == 4:
		return 20 * time.Second
	default:
		return 30 * time.Second
	}
}

func recordVerifyVMAction(base, poc, run string, smoke bool, reconcileAfter ...time.Time) (string, error) {
	lead := "verify-vm:" + strings.TrimSpace(base)
	var reconcileAfterUnix int64
	if len(reconcileAfter) > 0 {
		reconcileAfterUnix = reconcileAfter[0].Unix()
	}
	rec, err := learning.RecordFeedback(learning.FeedbackRecord{
		Kind:               "action",
		Lead:               lead,
		ActionType:         "verify",
		Boundary:           "throwaway Tart VM",
		Target:             strings.TrimSpace(run),
		Input:              strings.TrimSpace(poc),
		CheapFilter:        "run PoC in isolated Tart VM and pair the observation to the same attempt",
		Oracle:             "guest run + crash triage oracle",
		ExpectedArtifact:   "guest status, run output, and optional crash IPS",
		StopRule:           "write the observation after the VM run finishes",
		ReconcileAfterUnix: reconcileAfterUnix,
		Smoke:              smoke,
	})
	if err != nil {
		return "", err
	}
	return rec.ID, nil
}

func verifyVMAdmitAndRecordAction(preflight func() error, record func() (string, error)) (string, error) {
	if preflight == nil || record == nil {
		return "", fmt.Errorf("verify-vm admission and feedback callbacks are required")
	}
	if err := preflight(); err != nil {
		return "", err
	}
	return record()
}

func verifyVMRunSlotAdmitAndRecordAction(acquire func() (func(), error), record func() (string, error)) (string, func(), error) {
	if acquire == nil || record == nil {
		return "", nil, fmt.Errorf("verify-vm run-slot admission and feedback callbacks are required")
	}
	unlock, err := acquire()
	if err != nil {
		return "", nil, err
	}
	actionID, err := record()
	if err != nil {
		unlock()
		return "", nil, err
	}
	return actionID, unlock, nil
}

func verifyVMFeedbackDeadline(slotWait, boot, run time.Duration, hasControl bool) time.Duration {
	payloadRuns := run
	if hasControl {
		payloadRuns += run
	}
	// Crash-report and kernel-panic collection can reboot the guest and poll it
	// twice. Keep that bounded oracle budget explicit so the generic feedback
	// watchdog never races a legitimate verify-vm action.
	const oracleBudget = 20 * time.Minute
	deadline := slotWait + boot + payloadRuns + oracleBudget
	if deadline < 45*time.Minute {
		return 45 * time.Minute
	}
	return deadline
}

func recordVerifyVMFeedback(base, poc, run string, res map[string]any) {
	status := verifyVMResultString(res, "status")
	if status == "" {
		status = "unknown"
	}
	evidence := verifyVMResultString(res, "evidence")
	if evidence == "" {
		evidence = verifyVMResultString(res, "run_output")
	}
	// §2b SIP-on verification marker. A real crash artifact produced in a guest whose OWN
	// csrutil reports ENABLED is a genuine SIP-on run, so stamp the token that lifts the
	// sipDependentHold gate (outcome.go). Grounded in the guest's actual csrutil status —
	// picking a base NAME is not enough; the booted guest must truly report SIP enabled.
	sipMarker := ""
	if sipEnabled, _ := res["sip_enabled"].(bool); sipEnabled {
		switch status {
		case "crashed":
			sipMarker = fmt.Sprintf(" SIP-ON VERIFIED base=%s csrutil=enabled", strings.TrimSpace(base))
			res["sip_on_verified"] = strings.TrimSpace(sipMarker)
		case "completed_no_crash":
			sipMarker = fmt.Sprintf(" SIP enabled control base=%s csrutil=enabled", strings.TrimSpace(base))
		}
	}
	lead := "verify-vm:" + strings.TrimSpace(base)
	smoke, _ := res["smoke"].(bool)
	if !smoke && strings.TrimSpace(run) == verifyVMSmokeRunCommand {
		smoke = true
	}
	sipEnabled, _ := res["sip_enabled"].(bool)
	preTarget, _ := res["pre_target"].(bool)
	targetTriggered, _ := res["target_trigger_sent"].(bool)
	outcome := status
	failureClass := verifyVMFailureClass(status)
	nextAction := verifyVMNextAction(status)
	memoryWrite := "verify-vm " + status
	preTargetBlockedSet := false
	preTargetBlocked := false
	if targetTriggered && !smoke && status == "completed_no_crash" {
		outcome = "parsed"
		failureClass = "none"
		nextAction = "modify"
		memoryWrite = "verify-vm target-triggered no-crash; mutate structure next"
		preTarget = false
		preTargetBlockedSet = true
	}
	artifact := verifyVMResultString(res, "ips")
	if artifact == "" {
		artifact = verifyVMResultString(res, "run_output_path")
	}
	targetMarker := ""
	if targetTriggered {
		targetMarker = " target_trigger_sent=true"
	}
	_, _ = learning.RecordFeedback(learning.FeedbackRecord{
		ID:                  verifyVMResultString(res, "feedback_action_id"),
		Kind:                "observation",
		Lead:                lead,
		ActionType:          "verify",
		Boundary:            "throwaway Tart VM",
		Target:              strings.TrimSpace(run),
		Input:               strings.TrimSpace(poc),
		Outcome:             outcome,
		OracleResult:        fmt.Sprintf("verify-vm status=%s%s vm=%s evidence=%s%s", status, targetMarker, verifyVMResultString(res, "vm"), clipVerifyVMEvidence(evidence), sipMarker),
		Artifact:            artifact,
		FailureClass:        failureClass,
		FailureSubtype:      verifyVMResultString(res, "failure_subtype"),
		BlockerClass:        verifyVMResultString(res, "blocker_class"),
		NextAction:          nextAction,
		MemoryWrite:         memoryWrite,
		Smoke:               smoke,
		PreTarget:           preTarget,
		PreTargetBlocked:    preTargetBlocked,
		PreTargetBlockedSet: preTargetBlockedSet,
		SIPEnabled:          sipEnabled,
		GuestMacOSVersion:   verifyVMResultString(res, "guest_macos_version"),
		GuestBuild:          verifyVMResultString(res, "guest_build"),
	})
}

func verifyVMResultString(res map[string]any, key string) string {
	value, ok := res[key]
	if !ok || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func verifyVMFailureClass(status string) string {
	switch status {
	case "completed_no_crash", "crashed", "crashed_unverified":
		return "none"
	case "build_failed", "run_error":
		return "invalid-command"
	case "boot_timeout", "timeout", "error":
		return "transient-infra"
	case "gui_session_absent", "guest_start_failed":
		// External host-resource absence, carried by the typed failure_subtype
		// written at the failure site (gui-session / tart-vm). The class stays
		// transient-infra because that is the pair the escalation projector
		// requires to park a lead on a resource instead of burning it negative.
		return "transient-infra"
	default:
		return "transient-infra"
	}
}

func verifyVMNextAction(status string) string {
	switch status {
	case "completed_no_crash":
		return "continue mutation"
	case "crashed":
		return "collect IPS mutate"
	case "crashed_unverified":
		return "capture .ips proving the faulting fn + payload-vs-control differential before claiming a crash"
	case "boot_timeout":
		return "fix VM infra"
	case "gui_session_absent", "guest_start_failed":
		// MUST be the typed `retry-later`, not free text: ApplyFeedbackEscalationResourceState
		// only sets PreTargetBlocked + ResourceBlockerSubtype for
		// transient-infra + retry-later, and that park is what stops the lead
		// re-leasing into the same deterministic host failure until a
		// resource_delta proves the session/VM came back.
		return "retry-later"
	case "build_failed":
		return "fix build command"
	case "run_error":
		return "fix trigger"
	case "timeout":
		return "rotate method; increase the deadline only when bounded progress markers justify it"
	default:
		return "retry-later"
	}
}

// verifyVMIPSBaselineFindCommand snapshots crash reports that already exist in the guest.
// The collection window below is `-mmin -10`, so a 120-minute baseline provably covers every
// report the collector could later adopt.
const verifyVMIPSBaselineFindCommand = `find ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports -name '*.ips' -mmin -120 2>/dev/null | tail -200`

// verifyVMIPSBaseline records the .ips paths present in the guest BEFORE the trigger runs.
//
// A DISTINCT-VICTIM crash — the only userspace shape Gate 0 accepts — leaves the PoC harness's
// own exit status clean, because the victim (BlastDoor, QuickLookSatellite, a daemon) is a
// different process. `crashSignal(runOut)` is therefore empty for exactly the highest-value
// artifact class, and the terminal status fell through to `completed_no_crash` while a fresh,
// target-matching .ips sat in `res["ips"]`. Set-difference against this baseline is the
// corroboration that replaces the missing exit signal: a path absent here and present after the
// trigger provably post-dates it, with no clock skew and no reliance on a coarse -mmin window.
//
// ok=false means the probe itself failed. The caller must then FAIL CLOSED to signal-only
// admission: an unreadable baseline is unobservable, never "nothing existed".
func verifyVMIPSBaseline(name string, exec func(string, int, string) (string, error)) (map[string]bool, bool) {
	out, err := exec(name, 30, verifyVMIPSBaselineFindCommand)
	if err != nil {
		return nil, false
	}
	set := map[string]bool{}
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasSuffix(ln, ".ips") {
			set[ln] = true
		}
	}
	return set, true
}

// verifyVMPanicFindCommand lists the kernel panic reports a run may adopt. The window mirrors
// the userspace `-mmin -10` collector, widened to cover the guest's own post-panic reboot.
const verifyVMPanicFindCommand = `find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports \( -iname '*.panic' -o -iname 'Kernel-*.ips' -o -iname 'panic-*.ips' \) -mmin -15 2>/dev/null | tail -3`

// verifyVMPanicBaselineFindCommand is the kernel-side twin of verifyVMIPSBaselineFindCommand:
// a 120-minute snapshot provably covers every report the 15-minute collector could adopt.
const verifyVMPanicBaselineFindCommand = `find /Library/Logs/DiagnosticReports ~/Library/Logs/DiagnosticReports \( -iname '*.panic' -o -iname 'Kernel-*.ips' -o -iname 'panic-*.ips' \) -mmin -120 2>/dev/null | tail -200`

// verifyVMPanicBaseline records the panic reports present in the guest BEFORE the trigger.
// Without it a report carried by the base image (or written by an earlier lane on a reused
// clone) could be adopted as this run's kernel-panic artifact — a fabricated Gate-0 artifact,
// the exact failure class the .ips baseline already prevents on the userspace side.
//
// ok=false means the probe itself failed; callers keep the pre-baseline behaviour rather than
// silently treating "unreadable" as "nothing existed".
func verifyVMPanicBaseline(name string, exec func(string, int, string) (string, error)) (map[string]bool, bool) {
	out, err := exec(name, 30, verifyVMPanicBaselineFindCommand)
	if err != nil {
		return nil, false
	}
	set := map[string]bool{}
	for _, ln := range strings.Split(strings.TrimSpace(out), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			set[ln] = true
		}
	}
	return set, true
}

// verifyVMAdoptablePanicPaths filters a panic `find` listing down to the reports this run may
// adopt. A path already present in the pre-trigger baseline proves nothing about this run and is
// dropped outright. When the baseline probe failed (baselineOK=false) every candidate is kept:
// the collector predates any baseline at all, so an unobservable baseline must not delete the
// capture path that already worked.
func verifyVMAdoptablePanicPaths(list string, baseline map[string]bool, baselineOK bool) []string {
	var out []string
	for _, ln := range strings.Split(strings.TrimSpace(list), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if baselineOK && baseline[ln] {
			continue
		}
		out = append(out, ln)
	}
	return out
}

// verifyVMPanicProbeNeeded decides whether the kernel-panic collector runs.
//
// It keys off the EVIDENCE ALREADY CAPTURED, never off guest reachability or the run command's
// exit. The previous gate was `runErr != nil && guest unreachable`, which silently discarded the
// most common kernel-death shape on Apple silicon guests: XNU panics, the guest AUTO-REBOOTS, and
// by the time the run deadline expires `echo vmok` succeeds again. The collector then never ran,
// so a reproducible whole-kernel death reported `status=timeout` with empty `crash_signal` /
// `faulting_fn` while `/Library/Logs/DiagnosticReports/*.panic` sat unread in the guest and the
// clone was deleted with it (observed on yield:smbfs-xsym-shortread-uninit-tail, three separate
// SIP-on 26A5421a boots). Probing whenever no userspace artifact was adopted makes that whole
// class impossible; a userspace .ips still wins, so this can never overwrite a distinct-victim
// capture.
func verifyVMPanicProbeNeeded(faultingFn string) bool {
	return strings.TrimSpace(faultingFn) == ""
}

// readVerifyVMDiagnostic requires a completed, nonempty copy-out. guestExec
// returns CombinedOutput even on error; partial bytes and stderr cannot prove
// that a crash report was captured. Keep successful bytes unchanged for hashing.
func readVerifyVMDiagnostic(name, guestPath string, exec func(string, int, string) (string, error)) (string, bool) {
	txt, err := exec(name, 30, "cat "+guestPath)
	if err != nil || strings.TrimSpace(txt) == "" {
		return "", false
	}
	return txt, true
}

// collectVerifyVMPanic copies the first adoptable panic report out of the guest onto a durable
// host path and returns its parsed report. Like the .ips collector it reports success only from
// the PERSISTED host path, so an empty copy-out never counts as a captured artifact.
func collectVerifyVMPanic(name string, paths []string, exec func(string, int, string) (string, error)) (string, ips.Report, bool) {
	for _, guestPath := range paths {
		txt, copied := readVerifyVMDiagnostic(name, guestPath, exec)
		if !copied {
			continue
		}
		evDir := filepath.Join("work", "verify-vm-evidence")
		if os.MkdirAll(evDir, 0o755) != nil {
			continue
		}
		evPath := filepath.Join(evDir, name+"_"+filepath.Base(guestPath))
		if os.WriteFile(evPath, []byte(txt), 0o644) != nil {
			continue
		}
		return evPath, ips.Parse(txt), true
	}
	return "", ips.Report{}, false
}

// persistVerifyVMRunOutput writes the COMPLETE guest run output to a durable host path and
// returns that path plus its sha256.
//
// res["run_output"] keeps only `lastN(runOut, 1500)`. That tail is fine for a fault line, but a
// lane whose evidence IS the transcript — a per-iteration (S,L) matrix, a bisect table, a
// heartbeat sequence — loses its head the moment the run is longer than the cap, and the clone
// that held the real bytes is deleted seconds later. The LOOP ENGINEERING CONTRACT is explicit
// that a truncated excerpt is navigation, never checker evidence: the raw bytes must survive with
// a path and a hash. Empty output writes nothing, so a clean run gains no stray file.
func persistVerifyVMRunOutput(name, out string) (string, string, bool) {
	if strings.TrimSpace(out) == "" {
		return "", "", false
	}
	evDir := filepath.Join("work", "verify-vm-evidence")
	if os.MkdirAll(evDir, 0o755) != nil {
		return "", "", false
	}
	evPath := filepath.Join(evDir, name+"_run_output.txt")
	if os.WriteFile(evPath, []byte(out), 0o644) != nil {
		return "", "", false
	}
	return evPath, fmt.Sprintf("%x", sha256.Sum256([]byte(out))), true
}

// Preserve the exact uploaded input before a disposable VM can run or disappear.
// The guest transcript alone cannot reconstruct a producer for a later mutation.
func persistVerifyVMPoC(name, path string, data []byte) (string, string, error) {
	if strings.TrimSpace(path) == "" {
		return "", "", nil
	}
	evDir := filepath.Join("work", "verify-vm-evidence")
	if err := os.MkdirAll(evDir, 0o755); err != nil {
		return "", "", err
	}
	evPath := filepath.Join(evDir, name+"_poc_"+sanitizeName(path))
	if err := os.WriteFile(evPath, data, 0o600); err != nil {
		return "", "", err
	}
	return evPath, fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// verifyVMCrashInputs is the typed evidence set the terminal status decision keys off. It exists
// so the decision is a pure, exhaustively testable function instead of an inline switch over
// local variables: the whole CLASS of "terminal status disagrees with the captured artifact" is
// only preventable if the decision can be tested without a live guest.
type verifyVMCrashInputs struct {
	// PanicFound: a kernel .panic/Kernel-*.ips was copied out of the guest.
	PanicFound bool
	// ControlAlsoCrashed: the benign control produced the SAME crash evidence, so the crash is
	// environmental teardown rather than payload-caused.
	ControlAlsoCrashed bool
	// CrashSignal is the guest run command's own fault evidence (exit 128+signal or a shell
	// fault line). Empty for every distinct-victim crash.
	CrashSignal string
	// IPSFound: a userspace .ips was parsed and persisted to a durable host path.
	IPSFound bool
	// IPSPostTrigger: the adopted .ips path was absent from the pre-trigger baseline, so it was
	// created by this run. False whenever the baseline probe failed (fail closed).
	IPSPostTrigger bool
	// SelfHarness: the .ips procName is the PoC harness itself — no boundary crossed
	// (the OE900000000025 class).
	SelfHarness bool
	// Verdict is the parsed §9d faulting-thread verdict.
	Verdict string
	// GuestWedged: guest went unreachable and never recovered, with no log captured.
	GuestWedged bool
	// RunFailed: the guest run command returned an error.
	RunFailed bool
}

// verifyVMCrashIPS admits only a report with a named victim, a faulting leaf,
// and a crash exception, excluding simulated reports. Jetsam and simulated IPS
// files are useful diagnostics; their timestamp does not establish a crash.
func verifyVMCrashIPS(rep ips.Report) bool {
	return !rep.Simulated && strings.TrimSpace(rep.Proc) != "" && strings.TrimSpace(rep.FaultingFn) != "" && strings.HasPrefix(rep.ExceptionType, "EXC_")
}

// verifyVMControlCrashIPS keeps the control check conservative: a matching
// diagnostic can disprove payload causality even when it has no parsed frame.
func verifyVMControlCrashIPS(rep ips.Report, victim string) bool {
	return !rep.Simulated && rep.Proc != "" && rep.Proc == victim
}

// verifyVMTerminalStatus maps the captured evidence to the terminal status/verdict pair.
//
// Crash corroboration is `CrashSignal != "" || IPSPostTrigger`, NOT `CrashSignal != ""` alone.
// Requiring the harness's own exit signal silently discarded every distinct-victim Gate-0
// artifact; a provably post-trigger .ips is the same grade of evidence and is what Gate 0
// actually asks for. Every downgrade that guarded the signal path (control differential,
// self-harness, recoverable-DoS verdict) guards the .ips path identically, so widening the
// admission does not widen what counts as a real crash.
//
// Returns ("", "") when no crash class applies, leaving the caller to handle run failure and the
// clean-completion default.
func verifyVMTerminalStatus(in verifyVMCrashInputs) (string, string) {
	crashVerdict := func(fallback string) string {
		if in.Verdict != "" && in.Verdict != "no-far" {
			return in.Verdict
		}
		return fallback
	}
	// A post-trigger .ips corroborates the crash exactly as the harness exit signal does.
	corroborated := in.CrashSignal != "" || in.IPSPostTrigger
	switch {
	case in.PanicFound && isDoSVerdict(in.Verdict):
		// A captured panic whose parsed verdict is a recoverable DoS -- e.g. a defensive XNU
		// lock-invariant assertion (kernel-panic-assertion-dos, the UDF 1790297205 class) -- is a
		// real crash but NOT a bankable memory-corruption win. Bank it as crashed_unverified with
		// its DoS verdict so it is not over-claimed; the underlying race stays convertible.
		return "crashed_unverified", in.Verdict
	case in.PanicFound:
		return "crashed", crashVerdict("kernel-panic")
	case in.ControlAlsoCrashed:
		return "crashed_unverified", "control-also-crashed-environmental"
	case corroborated && in.IPSFound && in.SelfHarness:
		return "crashed_unverified", "self-harness-no-boundary"
	case corroborated && in.IPSFound && isDoSVerdict(in.Verdict):
		return "crashed_unverified", in.Verdict
	case corroborated && in.IPSFound:
		if in.CrashSignal != "" {
			return "crashed", crashVerdict("crash-" + in.CrashSignal)
		}
		// Harness exited clean and the .ips post-dates the trigger: a distinct victim faulted.
		return "crashed", crashVerdict("crash-distinct-victim-ips")
	case in.GuestWedged:
		return "crashed_unverified", "guest-wedged-suspected-panic-no-log"
	case in.CrashSignal != "":
		return "crashed_unverified", "crash-" + in.CrashSignal + "-no-ips"
	}
	return "", ""
}

// crashSignal returns SIGxxx if run output shows a memory-safety fault
// (exit 128+signal or a shell fault line); otherwise "".
func crashSignal(out string) string {
	for code, name := range map[string]string{
		"132": "SIGILL",
		"133": "SIGTRAP",
		"134": "SIGABRT",
		"136": "SIGFPE",
		"138": "SIGBUS",
		"139": "SIGSEGV",
	} {
		if regexp.MustCompile(`(^|[^A-Za-z0-9_])rc=` + code + `\b`).MatchString(out) {
			return name
		}
	}
	for txt, name := range map[string]string{
		"Segmentation fault":       "SIGSEGV",
		"Bus error":                "SIGBUS",
		"Abort trap":               "SIGABRT",
		"Illegal instruction":      "SIGILL",
		"Trace/BPT":                "SIGTRAP",
		"Floating point exception": "SIGFPE",
	} {
		if strings.Contains(out, txt) {
			return name
		}
	}
	return ""
}

type verifyVMSecondsFlag struct {
	value int
}

func (f *verifyVMSecondsFlag) String() string {
	if f == nil {
		return ""
	}
	return strconv.Itoa(f.value)
}

func (f *verifyVMSecondsFlag) Set(raw string) error {
	d, ok := parseVerifyGateTimeoutDuration(raw)
	if !ok {
		return fmt.Errorf("flag requires positive seconds or duration, e.g. 150, 150s, or 2m30s")
	}
	secs := int(d.Round(time.Second) / time.Second)
	if secs <= 0 {
		return fmt.Errorf("flag requires positive seconds or duration, e.g. 150, 150s, or 2m30s")
	}
	f.value = secs
	return nil
}

func (f *verifyVMSecondsFlag) Int() int {
	if f == nil {
		return 0
	}
	return f.value
}

var verifyVMSwiftcRe = regexp.MustCompile(`(^|[\s;&|()])((?:/[^ \t\n;&|()]+/)?swiftc)([\s;&|()]|$)`)
var verifyVMPlutilDottedInsertRe = regexp.MustCompile(`(^|[\s;&|()])((?:/[^ \t\n;&|()]+/)?plutil\s+-insert\s+)(com(?:\.[A-Za-z0-9_-]+){2,})($|[\s;&|()])`)

// verifyVMGuestDeveloperToolList is the single source of truth for tools that
// APPLEWORM-managed runtime Tart bases do not ship. Longer names come first so the
// derived alternation prefers clang++ over clang and python3 over python.
var verifyVMGuestDeveloperToolList = []string{
	"clang++", "clang", "gcc", "cc", "swiftc", "swift", "xcrun", "xcodebuild", "make", "python3", "python",
}

func verifyVMGuestDeveloperToolAlternation() string {
	parts := make([]string, 0, len(verifyVMGuestDeveloperToolList))
	for _, tool := range verifyVMGuestDeveloperToolList {
		parts = append(parts, regexp.QuoteMeta(tool))
	}
	return strings.Join(parts, "|")
}

var verifyVMGuestDeveloperToolRe = regexp.MustCompile(`(^|[\s;&|()])((?:/[^ \t\n;&|()]+/)?(` + verifyVMGuestDeveloperToolAlternation() + `))([\s;&|()]|$)`)

// verifyVMGuestDeveloperToolCommandPositionRe matches a developer tool only in
// shell COMMAND position (line start, after ;/&/|/( , optionally behind
// VAR=value prefixes). Script bodies are prose-heavy, so the looser
// whitespace-anchored form used for command strings would reject a script that
// merely mentions "make" inside an echo.
var verifyVMGuestDeveloperToolCommandPositionRe = regexp.MustCompile(
	`(?:^|[;&|(])[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=[^ \t\n]*[ \t]+)*((?:/[^ \t\n;&|()]+/)?(` + verifyVMGuestDeveloperToolAlternation() + `))(?:[ \t;&|()]|$)`)

// verifyVMGuestCoreutilsTimeoutWrapperRe matches a GNU coreutils timeout
// wrapper ("timeout" or "gtimeout") in shell COMMAND position only (text start,
// a NEWLINE-separated line start, after ;/&/|/( , optionally behind VAR=value
// prefixes, optionally path-prefixed). Stock macOS Tart bases ship NEITHER
// binary (coreutils is only on the brew host), so a guest command wrapped in one
// dies "sh: gtimeout: command not found; target command not launched" AFTER a
// full clone+boot with TARGET_TRIGGER_SENT=0 — the exact pathology the
// developer-tool preflight already guards (feedback ledger 2026-10-04 and
// 2026-10-05: quicklook-mobileprovision-handler-26a434 invalid-command). verify-
// vm already bounds every guest command via its own -timeout/context deadline,
// so the wrapper is redundant as well as absent. Command position keeps an
// echo/printf that merely mentions "timeout" from being flagged. The leading and
// trailing separator classes include \n/\r so a wrapper on a non-first line of a
// multi-line guest script (the common PoC shape, newline-separated not
// ;-separated) is caught at admission instead of after a wasted clone+boot — a
// bare `^` without (?m) only anchors text start, which let the multi-line shape
// evade this guard. "gtimeout" is listed first so it is preferred over the
// "timeout" prefix in the reported match.
var verifyVMGuestCoreutilsTimeoutWrapperRe = regexp.MustCompile(
	`(?:^|[;&|(\n\r])[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=[^ \t\n]*[ \t]+)*((?:/[^ \t\n;&|()]+/)?(gtimeout|timeout))(?:[ \t;&|()\n\r]|$)`)

func verifyVMBuildCommand(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	const cacheRoot = "/tmp/appleworm-build-cache"
	command = rewriteVerifyVMPlutilDottedInserts(command)
	if verifyVMSwiftcRe.MatchString(command) && !strings.Contains(command, "-module-cache-path") {
		command = verifyVMSwiftcRe.ReplaceAllString(command, `${1}${2} -module-cache-path `+cacheRoot+`/swift-module${3}`)
	}
	return "mkdir -p " + cacheRoot + "/xdg " + cacheRoot + "/clang-module " + cacheRoot + "/swift-module" +
		" && export XDG_CACHE_HOME=" + cacheRoot + "/xdg CLANG_MODULE_CACHE_PATH=" + cacheRoot + "/clang-module SWIFT_MODULE_CACHE_PATH=" + cacheRoot + "/swift-module" +
		" && set -e; " + command
}

func rewriteVerifyVMPlutilDottedInserts(command string) string {
	matches := verifyVMPlutilDottedInsertRe.FindAllStringSubmatchIndex(command, -1)
	if len(matches) == 0 {
		return command
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(command[last:m[0]])
		b.WriteString(command[m[2]:m[3]])
		b.WriteString(command[m[4]:m[5]])
		key := command[m[6]:m[7]]
		b.WriteString(shellSingleQuote(strings.ReplaceAll(key, ".", `\.`)))
		b.WriteString(command[m[8]:m[9]])
		last = m[1]
	}
	b.WriteString(command[last:])
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func tartCmd(secs int, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs)*time.Second)
	defer cancel()
	bin := "tart"
	if home, herr := os.UserHomeDir(); herr == nil {
		guard := filepath.Join(home, ".local", "bin", "tart")
		if fi, serr := os.Stat(guard); serr == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			bin = guard
		}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = tartCommandEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func tartCommandEnv(env []string) []string {
	const lockDirKey = "APPLEWORM_TART_LOCKDIR="
	const heldKey = "APPLEWORM_TART_LIFECYCLE_LOCK_HELD="
	out := make([]string, 0, len(env)+2)
	for _, item := range env {
		if !strings.HasPrefix(item, lockDirKey) && !strings.HasPrefix(item, heldKey) {
			out = append(out, item)
		}
	}
	return append(out,
		lockDirKey+tartLockPath("appleworm-tart-store.lock.d"),
		heldKey+"1",
	)
}

func verifyVMSelectedSIPOffBase(lab labresources.Resources) string {
	hostExact := lab.SIPOffBase()
	if hostExact == "" {
		return ""
	}
	fallback := lab.SIPOffFallbackBase()
	if fallback == "" {
		return hostExact
	}
	if tartVerifyVMSmokeHealthy(hostExact) {
		return hostExact
	}
	return fallback
}

func tartVerifyVMSmokeHealthy(base string) bool {
	rec, ok := latestTartVerifyVMSmokeObservation(base)
	if !ok {
		return false
	}
	age := time.Since(time.Unix(rec.Unix, 0))
	if rec.Unix <= 0 || age < 0 || age > tartVerifyVMSmokeMaxAge {
		return false
	}
	return strings.ToLower(strings.TrimSpace(rec.Outcome)) == "completed_no_crash"
}

func tartLockPath(name string) string {
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_TART_LOCK_ROOT")); root != "" {
		return filepath.Join(root, name)
	}
	return filepath.Join("/tmp", fmt.Sprintf("appleworm-tart-%d", os.Getuid()), name)
}

func verifyVMBaseHostPreflight(lab labresources.Resources, baseName, wantSIP string, explicitBase bool, host doctorHostOS) error {
	// Bases are matched against the verification target: the lab-resources pin when set,
	// otherwise the live host. The pin keeps runtime evidence on shipping software while
	// the runtime host is deliberately staged onto a developer beta for variant diffing.
	target := verifyVMVerificationTarget(lab, host)
	if strings.TrimSpace(target.Version) == "" || strings.TrimSpace(target.Build) == "" {
		return fmt.Errorf("neither a lab-resources verification-target pin nor host sw_vers is available; refusing verify-vm because APPLEWORM requires target-exact Tart bases")
	}
	if explicitBase {
		meta, ok := tartBaseMetadata(lab, baseName)
		if ok {
			if err := verifyVMBaseMetadataHostExact(baseName, meta, target); err == nil {
				return nil
			} else if verifyVMProtectedCVEVictim(lab, meta, wantSIP) {
				return nil
			} else if verifyVMExplicitBaseHostMismatchOverrideAllowed() {
				return nil
			} else {
				return fmt.Errorf("explicit Tart base %s is not host-exact: %w; set %s=1 only for a manual non-autonomous experiment", baseName, err, verifyVMHostMismatchOverrideEnv)
			}
		}
		if verifyVMExplicitBaseHostMismatchOverrideAllowed() {
			return nil
		}
		return fmt.Errorf("explicit Tart base %s has no tart.bases metadata; cannot prove target-exact %s/%s; set %s=1 only for a manual non-autonomous experiment",
			baseName, target.Version, target.Build, verifyVMHostMismatchOverrideEnv)
	}
	meta, ok := selectedProtectedTartBase(lab, baseName, wantSIP)
	if !ok {
		return fmt.Errorf("selected Tart base %s is not protected with SIP %s metadata", baseName, wantSIP)
	}
	// The SIP-off fallback base is a known-good non-host-exact safety net used
	// when the host-exact SIP-off base is unhealthy. It is explicitly allowed
	// for SIP-off reachability/artifact verification; any resulting artifact is
	// stamped with sip_off_fallback_used so downstream gates know the version.
	if wantSIP == "off" && baseName == lab.SIPOffFallbackBase() {
		return nil
	}
	return verifyVMBaseMetadataHostExact(baseName, meta, target)
}

// verifyVMVerificationTarget resolves the macOS version/build that Tart bases must match:
// the lab-resources pin when both fields are set, otherwise the live host. A half-filled
// pin falls back to the host rather than widening what counts as target-exact.
func verifyVMVerificationTarget(lab labresources.Resources, host doctorHostOS) doctorHostOS {
	if version, build := lab.VerificationTarget(); version != "" && build != "" {
		return doctorHostOS{Version: version, Build: build}
	}
	return host
}

func verifyVMProtectedCVEVictim(lab labresources.Resources, meta labresources.Base, wantSIP string) bool {
	if strings.ToLower(strings.TrimSpace(meta.Role)) != "cve-victim" ||
		strings.ToLower(strings.TrimSpace(meta.Status)) != "protected" ||
		strings.TrimSpace(meta.MacOSVersion) == "" ||
		strings.TrimSpace(meta.Build) == "" {
		return false
	}
	protected := false
	for _, name := range lab.Tart.ProtectedBases {
		if strings.TrimSpace(name) == strings.TrimSpace(meta.Name) {
			protected = true
			break
		}
	}
	if !protected {
		return false
	}
	wantSIP = strings.ToLower(strings.TrimSpace(wantSIP))
	return wantSIP == "" || wantSIP == strings.ToLower(strings.TrimSpace(meta.SIP))
}

func verifyVMCVEVictimReadinessBlocker(lab labresources.Resources, baseName string, explicitBase, smoke bool, now time.Time) string {
	if !explicitBase || smoke {
		return ""
	}
	meta, ok := tartBaseMetadata(lab, baseName)
	if !ok || !verifyVMProtectedCVEVictim(lab, meta, meta.SIP) {
		return ""
	}
	return tartVerifyVMSmokeBlocker(baseName, now)
}

func verifyVMFeedbackInput(poc, repairMethod string) string {
	if method := strings.TrimSpace(repairMethod); method != "" {
		return "repair_method=" + method
	}
	return strings.TrimSpace(poc)
}

func verifyVMHistoricalSmokeRetryBlocker(lab labresources.Resources, baseName string, explicitBase, smoke bool, repairMethod string, records []learning.FeedbackRecord) string {
	if !explicitBase || !smoke {
		return ""
	}
	meta, ok := tartBaseMetadata(lab, baseName)
	if !ok || !verifyVMProtectedCVEVictim(lab, meta, meta.SIP) {
		return ""
	}
	lead := "verify-vm:" + strings.TrimSpace(baseName)
	var failedUnix, deltaUnix int64
	failedMethods := map[string]bool{}
	for _, rec := range records {
		if !strings.EqualFold(strings.TrimSpace(rec.Kind), "observation") ||
			!strings.EqualFold(strings.TrimSpace(rec.Lead), lead) {
			continue
		}
		if rec.ResourceDelta && rec.Unix >= deltaUnix {
			deltaUnix = rec.Unix
		}
		if !rec.Smoke || !strings.EqualFold(strings.TrimSpace(rec.FailureClass), "transient-infra") {
			continue
		}
		if rec.Unix >= failedUnix {
			failedUnix = rec.Unix
		}
		const prefix = "repair_method="
		if input := strings.TrimSpace(rec.Input); strings.HasPrefix(input, prefix) {
			failedMethods[strings.TrimSpace(strings.TrimPrefix(input, prefix))] = true
		}
	}
	if failedUnix == 0 || deltaUnix > failedUnix {
		return ""
	}
	method := strings.TrimSpace(repairMethod)
	if method == "" {
		return fmt.Sprintf("%s latest optional historical-base smoke failed; retry requires resource_delta=true or a distinct -repair-method", baseName)
	}
	if failedMethods[method] {
		return fmt.Sprintf("%s repair method %q already failed; retry requires resource_delta=true or a distinct -repair-method", baseName, method)
	}
	return ""
}

// verifyVMSmokeAutoClearBaseAbsentPark un-parks a health-watchdog smoke whose base
// was rebuilt after a base-absent park.
//
// A base-absent park (failure_subtype=tart-vm, retry-later) is recorded while the
// IPSW packer has not yet produced the image. Nothing auto-clears it once the base
// is later built -- a sibling base's healthy smoke deliberately does not speak for
// it (escalationFleetDeltaSpeaksForLead) -- so the watchdog's own smoke is refused
// at admission forever and doctor "Tart VM health" stays red (observed 61h on
// 2026-10-29: both macos-27.2-26b118 bases present and bootable, yet every smoke
// rejected with "remains parked by prior tart-vm observation"). The smoke is the
// one caller that both needs this base and can prove it is present, so it is the
// honest place to acknowledge the arrival.
//
// It records the resource_delta ONLY when the lead is parked by the base subtype
// (tart-vm) AND the base is present now. Presence is all it asserts; the smoke
// that follows tests boot health and re-parks honestly on a real failure, so this
// can never mask a still-broken base. The subtype must be tart-vm specifically:
// base presence does not prove a gui-session/device-absent resource arrived, so
// those parks are left intact. Dependencies are injected so the decision is unit
// tested without a ledger or a VM.
func verifyVMSmokeAutoClearBaseAbsentPark(
	lead, base string,
	parkSubtype func(lead, actionType string) (string, bool),
	basePresent func() bool,
	record func(learning.FeedbackRecord) (learning.FeedbackRecord, error),
) (string, bool) {
	subtype, parked := parkSubtype(lead, "verify")
	if !parked || subtype != "tart-vm" {
		return "", false
	}
	if !basePresent() {
		return "", false
	}
	_, _ = record(learning.FeedbackRecord{
		Kind: "observation", Lead: lead, ActionType: "verify",
		Outcome: "runnable", FailureClass: "none", FailureSubtype: subtype,
		NextAction: "extend", ResourceDelta: true,
		OracleResult: "resource arrived: base " + base + " present in tart list; prior park was " + subtype + " base-absent before the IPSW packer produced the image; presence verified, boot health pending this smoke",
		MemoryWrite:  "appleworm-mem workspace -fact tart base " + base + " present",
	})
	return subtype, true
}

// verifyVMSmokeAutoClearGUISessionPark un-parks a health-watchdog smoke parked
// under the gui-session subtype once the HOST Aqua/console session is back.
//
// A gui-session park (failure_subtype=gui-session, blocker_class=external-admission)
// is recorded while the runtime host sits at loginwindow with console=root and no
// gui/<uid> launchd domain, so Virtualization.framework cannot mint a host key and
// `tart run` fails before any guest starts. After an auto-update reboot the host
// re-auto-logins (console=owner, gui/<uid> up), but nothing clears the stale park:
// capability-refutation needs a gui_capable_sipon_aqua_session measurement that only
// a guest boot produces, yet admission refuses that boot on the stale park first --
// the deadlock that kept SIP-on verification dead for 7 days after the 2026-11-30
// seed update. verifyVMSmokeAutoClearBaseAbsentPark deliberately leaves gui-session
// parks intact (base presence says nothing about the session), so the smoke -- the
// one caller that needs the session and can cheaply prove its return with the same
// host-side blocker check admission used to record the park -- acknowledges it here,
// exactly mirroring the base-absent self-clear. Presence is all it asserts; the smoke
// that follows runs verifyVMGuestAquaProof and re-parks honestly if the guest cannot
// reach Aqua. Dependencies are injected so the decision is unit tested without a VM.
func verifyVMSmokeAutoClearGUISessionPark(
	lead string,
	parkSubtype func(lead, actionType string) (string, bool),
	hostSessionPresent func() bool,
	record func(learning.FeedbackRecord) (learning.FeedbackRecord, error),
) (string, bool) {
	subtype, parked := parkSubtype(lead, "verify")
	if !parked || subtype != "gui-session" {
		return "", false
	}
	if !hostSessionPresent() {
		return "", false
	}
	_, _ = record(learning.FeedbackRecord{
		Kind: "observation", Lead: lead, ActionType: "verify",
		Outcome: "runnable", FailureClass: "none", FailureSubtype: subtype,
		NextAction: "extend", ResourceDelta: true,
		OracleResult: "resource arrived: host Aqua/console session present (/dev/console owner != root and gui/<uid> launchd domain up) after reboot; prior park was gui-session from the host sitting at loginwindow; keybag unlock and guest Aqua proof pending this smoke",
		MemoryWrite:  "appleworm-mem workspace -fact host Aqua session present; gui-session park cleared for " + lead,
	})
	return subtype, true
}

// verifyVMClearStaleNonTargetBaseParks invalidates Tart base-absent parks whose base is no longer
// a current protected target (the host build moved on). verifyVMSmokeAutoClearBaseAbsentPark only
// clears the single base being smoked, and the watchdog only smokes current targets, so a park
// left on an old-build base is never otherwise cleared and lingers permanently. Such a park cannot
// speak to the current verification target, so clearing it is always safe; a base that is still a
// protected target is left to the smoke's own self-clear. Returns the number of parks invalidated.
func verifyVMClearStaleNonTargetBaseParks(
	protectedBases map[string]bool,
	parkedLeads func() []string,
	record func(learning.FeedbackRecord) (learning.FeedbackRecord, error),
) int {
	cleared := 0
	for _, lead := range parkedLeads() {
		base := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lead), "verify-vm:"))
		if base == "" || protectedBases[base] {
			continue
		}
		_, _ = record(learning.FeedbackRecord{
			Kind: "observation", Lead: lead, ActionType: "verify",
			Outcome: "runnable", FailureClass: "none", FailureSubtype: "tart-vm",
			NextAction: "extend", ResourceDelta: true,
			OracleResult: "provenance-stale: base " + base + " is no longer a protected Tart target (the host build moved on); a base-absent park cannot speak to the current verification target, so it is invalidated rather than lingering forever and inflating Tart-health analytics",
			MemoryWrite:  "appleworm-mem workspace -fact stale tart base-absent park invalidated for non-target base " + base,
		})
		cleared++
	}
	return cleared
}

func verifyVMExpectedGuestOS(lab labresources.Resources, baseName string, explicitBase bool, host doctorHostOS) doctorHostOS {
	if meta, ok := tartBaseMetadata(lab, baseName); ok {
		if explicitBase && verifyVMProtectedCVEVictim(lab, meta, meta.SIP) {
			return doctorHostOS{Version: strings.TrimSpace(meta.MacOSVersion), Build: strings.TrimSpace(meta.Build)}
		}
		if !explicitBase && strings.TrimSpace(baseName) == lab.SIPOffFallbackBase() {
			if fallback, ok := selectedProtectedTartBase(lab, baseName, "off"); ok {
				return doctorHostOS{Version: strings.TrimSpace(fallback.MacOSVersion), Build: strings.TrimSpace(fallback.Build)}
			}
		}
	}
	return verifyVMVerificationTarget(lab, host)
}

func tartBaseMetadata(lab labresources.Resources, name string) (labresources.Base, bool) {
	name = strings.TrimSpace(name)
	for _, base := range lab.Tart.Bases {
		if strings.TrimSpace(base.Name) == name {
			return base, true
		}
	}
	return labresources.Base{}, false
}

// verifyVMBaseMetadataHostExact checks a base against the resolved verification target,
// which is the live host unless lab resources pin it (see verifyVMVerificationTarget).
func verifyVMBaseMetadataHostExact(name string, meta labresources.Base, target doctorHostOS) error {
	version := strings.TrimSpace(meta.MacOSVersion)
	build := strings.TrimSpace(meta.Build)
	if version == "" || build == "" {
		return fmt.Errorf("%s metadata missing macOS version/build", name)
	}
	if version != strings.TrimSpace(target.Version) || build != strings.TrimSpace(target.Build) {
		return fmt.Errorf("%s metadata macOS=%s build=%s != target %s/%s", name, version, build, target.Version, target.Build)
	}
	return nil
}

func verifyVMExplicitBaseHostMismatchOverrideAllowed() bool {
	if strings.TrimSpace(os.Getenv(verifyVMHostMismatchOverrideEnv)) != "1" {
		return false
	}
	return !verifyVMAutonomousContext()
}

func verifyVMAutonomousContext() bool {
	for _, key := range []string{
		"APPLEWORM_AUTONOMOUS",
		"APPLEWORM_RUN_AUTONOMOUS",
		"APPLEWORM_RUN_AUTONOMOUS_LOCKED",
		"APPLEWORM_HUNTER_AUTONOMOUS",
		"APPLEWORM_OVERSEER_AUTONOMOUS",
	} {
		if strings.TrimSpace(os.Getenv(key)) != "" && strings.TrimSpace(os.Getenv(key)) != "0" {
			return true
		}
	}
	return false
}

var (
	verifyVMProductVersionLineRe = regexp.MustCompile(`^\d+(?:\.\d+){1,3}$`)
	verifyVMBuildVersionLineRe   = regexp.MustCompile(`^\d+[A-Za-z]\d+[A-Za-z0-9]*$`)
)

func parseVerifyVMGuestOSProbe(out string) doctorHostOS {
	var guest doctorHostOS
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "productversion:") {
			guest.Version = strings.TrimSpace(strings.TrimPrefix(line, line[:strings.Index(line, ":")+1]))
			continue
		}
		if strings.HasPrefix(lower, "buildversion:") {
			guest.Build = strings.TrimSpace(strings.TrimPrefix(line, line[:strings.Index(line, ":")+1]))
			continue
		}
		if guest.Version == "" && verifyVMProductVersionLineRe.MatchString(line) {
			guest.Version = line
			continue
		}
		if guest.Build == "" && verifyVMBuildVersionLineRe.MatchString(line) {
			guest.Build = line
		}
	}
	return guest
}

func verifyVMGuestMatchesHost(guest, host doctorHostOS) error {
	if strings.TrimSpace(host.Version) == "" || strings.TrimSpace(host.Build) == "" {
		return fmt.Errorf("host sw_vers unavailable; refusing verify-vm because APPLEWORM requires host-exact guests")
	}
	if strings.TrimSpace(guest.Version) != strings.TrimSpace(host.Version) || strings.TrimSpace(guest.Build) != strings.TrimSpace(host.Build) {
		return fmt.Errorf("guest sw_vers mismatch: guest=%s/%s host=%s/%s", emptyDoctorField(guest.Version), emptyDoctorField(guest.Build), host.Version, host.Build)
	}
	return nil
}

func verifyVMGuestMatchesExpected(guest, expected doctorHostOS) error {
	if strings.TrimSpace(expected.Version) == "" || strings.TrimSpace(expected.Build) == "" {
		return fmt.Errorf("expected guest macOS version/build unavailable; refusing verify-vm")
	}
	if strings.TrimSpace(guest.Version) != strings.TrimSpace(expected.Version) || strings.TrimSpace(guest.Build) != strings.TrimSpace(expected.Build) {
		return fmt.Errorf("guest sw_vers mismatch: guest=%s/%s expected=%s/%s", emptyDoctorField(guest.Version), emptyDoctorField(guest.Build), expected.Version, expected.Build)
	}
	return nil
}

func verifyVMGuestSIPState(wantSIP string, sipEnabled bool) error {
	switch strings.ToLower(strings.TrimSpace(wantSIP)) {
	case "on":
		if !sipEnabled {
			return fmt.Errorf("guest SIP mismatch: selected SIP-on base booted with csrutil disabled")
		}
	case "off":
		if sipEnabled {
			return fmt.Errorf("guest SIP mismatch: selected SIP-off base booted with csrutil enabled")
		}
	}
	return nil
}

// lockVerifyBase serializes the complete verify-vm lifecycle with every store-mutating
// Tart command. It deliberately uses the same directory lock as scripts/tart-guard.sh;
// a separate flock only serialized verify-vm peers and still allowed guard-mediated
// stop/delete/import operations to race clone into utimes(2) EPERM.
func lockVerifyBase() (func(), error) {
	return lockVerifyBaseWithin(verifyVMRunLockTimeout())
}

func lockVerifyBaseWithin(timeout time.Duration) (func(), error) {
	lockPath := tartLockPath("appleworm-tart-store.lock.d")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return func() {}, fmt.Errorf("verify-vm store lock dir: %w", err)
	}
	ownerPath := filepath.Join(lockPath, "owner.pid")
	expires := time.Now().Add(timeout)
	for {
		if err := os.Mkdir(lockPath, 0o700); err == nil {
			if err := os.WriteFile(ownerPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
				_ = os.Remove(lockPath)
				return func() {}, fmt.Errorf("verify-vm store lock owner: %w", err)
			}
			break
		} else if !os.IsExist(err) {
			return func() {}, fmt.Errorf("verify-vm store lock: %w", err)
		}
		owner, _ := os.ReadFile(ownerPath)
		pid, _ := strconv.Atoi(strings.TrimSpace(string(owner)))
		if pid > 0 {
			if proc, err := os.FindProcess(pid); err == nil && proc.Signal(syscall.Signal(0)) == nil {
				if timeout <= 0 || !time.Now().Before(expires) {
					return func() {}, fmt.Errorf("verify-vm store lock unavailable within %s; live owner pid=%d", timeout, pid)
				}
				time.Sleep(250 * time.Millisecond)
				continue
			}
		}
		_ = os.Remove(ownerPath)
		_ = os.Remove(lockPath)
		time.Sleep(25 * time.Millisecond)
	}
	return func() {
		_ = os.Remove(ownerPath)
		_ = os.Remove(lockPath)
	}, nil
}

// parseTartRunOwners maps a running guest name to the parent pid of the `tart run`
// process that owns it, parsed from `ps -axo pid=,ppid=,command=`.
//
// The executable token is anchored to the tart binary on purpose: hunter processes
// carry the whole APPLEWORM prompt in their argv, and that prompt contains the literal
// text "tart run" (the rule forbidding it). A substring scan would mistake a hunter
// for a VM owner and make every guest look owned.
func parseTartRunOwners(psOut string) map[string]int {
	owners := map[string]int{}
	for _, line := range strings.Split(psOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		exe := fields[2]
		if exe != "tart" && !strings.HasSuffix(exe, "/tart") {
			continue
		}
		if fields[3] != "run" {
			continue
		}
		for _, tok := range fields[4:] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if _, seen := owners[tok]; !seen {
				owners[tok] = ppid
			}
			break
		}
	}
	return owners
}

// unownedRunningGuests returns running guests that no live owner is responsible for:
// either no `tart run` process exists for them at all, or their owner was reparented
// to launchd (ppid 1) because the creating hunter exited.
//
// Such a guest is the permanent-wedge class. waitForTartFleetRunCapacity counts EVERY
// running guest against the cap, but both reapers are name-keyed and therefore blind to
// it: reapOrphanClones only matches an APPLEWORM-owned `<...>-<pid>` name, and stopRunningAPPLEWORMVMs
// only matches an `appleworm-` prefix. A guest named anything else that outlives its creator is
// counted forever and can never be freed, so the whole verify lane fails pre-target with
// "tart fleet full" until a human notices.
//
// Observed on M2 2026-08-07: `tart run --no-graphics smb-xsym-probe` (pid 52816, ppid 1)
// was left behind by a dead hunter and produced 47 identical
// transient-infra/tart-vm feedback rows on lead verify-vm:macos-26.6-25g72-sipon, plus 8
// more across sibling targets, before any of them reached a target trigger.
func unownedRunningGuests(running []string, owners map[string]int) []string {
	var out []string
	for _, name := range running {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if ppid, ok := owners[name]; ok && ppid > 1 {
			continue
		}
		out = append(out, name)
	}
	return out
}

// reapUnownedRunningGuests stops (never deletes) every running Tart guest with no live
// owner, freeing the fleet slots those guests hold. It is deliberately ownership-keyed
// rather than name-keyed so it covers the whole class, including guests created outside
// APPLEWORM naming by a raw `tart run`.
//
// Safety: a guest whose `tart run` still has a live non-launchd parent (an operator
// shell, or a live hunter) is never touched, and nothing is ever deleted, so a reap
// costs at most a reboot of a guest whose creator is already gone. If the process
// snapshot fails, ownership cannot be proven and nothing is reaped (fail-closed).
// Set APPLEWORM_TART_ORPHAN_REAP=0 to disable.
func reapUnownedRunningGuests(tart func(int, ...string) (string, error), psList func() (string, error)) string {
	if os.Getenv("APPLEWORM_TART_ORPHAN_REAP") == "0" {
		return ""
	}
	if tart == nil || psList == nil {
		return ""
	}
	inv, _, err := tartFleetInventoryFromCommand(tart)
	if err != nil || len(inv.Running) == 0 {
		return ""
	}
	psOut, psErr := psList()
	if psErr != nil {
		// Ownership unprovable -> never reap. A false reap is worse than a wait.
		return ""
	}
	orphans := unownedRunningGuests(inv.Running, parseTartRunOwners(psOut))
	if len(orphans) == 0 {
		return ""
	}
	var evidence []string
	for _, name := range orphans {
		if _, serr := tart(30, "stop", name); serr != nil {
			evidence = append(evidence, fmt.Sprintf("stop unowned guest %s failed: %v", name, serr))
			continue
		}
		evidence = append(evidence, "stopped unowned guest "+name)
	}
	return strings.Join(evidence, "; ")
}

// hostProcessSnapshot returns `ps -axo pid=,ppid=,command=` for ownership attribution.
func hostProcessSnapshot() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "pid=,ppid=,command=").Output()
	return string(out), err
}

// reapOrphanClones deletes APPLEWORM-owned `<...>-<pid>` clones whose owning process is dead.
// The per-run defer cleanup cannot run when a verify-vm process is SIGKILLed (timeout, OOM,
// redeploy), so orphaned clones accumulate (disk + name-collision on pid reuse). Called
// under the base lock so a reap never races a live clone.
func reapOrphanClones(prefix string, protectedBases ...string) {
	out, err := tartCmd(15, "list")
	if err != nil {
		return
	}
	protected := make(map[string]bool, len(protectedBases))
	for _, base := range protectedBases {
		if base = strings.TrimSpace(base); base != "" {
			protected[base] = true
		}
	}
	for _, name := range orphanCloneCandidates(out, prefix, protected, pidAlive) {
		_, _ = tartCmd(20, "stop", name)   // owner gone -> orphan clone; reap best-effort
		_, _ = tartCmd(60, "delete", name) //nolint
	}
}

// applewormEphemeralClonePrefix is the ownership prefix every APPLEWORM-created Tart guest carries,
// independent of which component minted it. tart.clone_prefix is only the verify-vm
// component's narrower prefix.
const applewormEphemeralClonePrefix = "appleworm-"

// orphanCloneCandidates selects Tart guest names that are orphaned ephemeral clones: an
// APPLEWORM-owned name whose trailing `-<pid>` segment names a process that no longer exists.
//
// It is deliberately keyed on the whole APPLEWORM ownership class (`appleworm-`) rather than only the
// configured clone prefix. Keying the ONLY delete-capable reaper on `<clonePrefix>-<pid>`
// was a host-wedging class, not a cosmetic gap: every other reaper in the system can stop
// but not delete (stopRunningAPPLEWORMVMs, reapUnownedRunningGuests) or matches a narrower probe
// prefix (`appleworm-tart-health-test-` in tart-vm-health-watchdog.sh), and the watchdog's
// delete-capable deep_cleanup only fires on stuck-state recovery. Observed on M2
// 2026-08-25: clone `appleworm-28844` (owner pid 28844 dead, created 2026-08-16) held 30 GB of
// real disk for nine days because the configured prefix was `appleworm-vm`, which pushed host
// free space to 95 GB, under scripts/tart-base-refresh.sh MIN_FREE_DISK_GB=100. Every base
// refresh then deferred on disk, so no SIP-on base could ever be built and 101 queued
// sip-on-tart / verify-vm-tart capability rows were blocked with no typed blocker naming
// disk as the cause.
//
// Safety, in order of strength:
//   - a protected base name is never a candidate;
//   - the segment after the final `-` must parse as a positive integer, so long-lived named
//     bases and refresh candidates (`appleworm-vm-25f71-yarr`, `appleworm-refresh-...-sipon.15072`)
//     can never be selected;
//   - the pid must be provably gone. pidAlive treats EPERM as alive, so pid reuse and
//     other-user owners both fail safe toward KEEPING the clone.
func orphanCloneCandidates(listOutput, clonePrefix string, protected map[string]bool, alive func(int) bool) []string {
	if alive == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(listOutput, "\n") {
		for _, tok := range strings.Fields(line) {
			if seen[tok] || protected[tok] {
				continue
			}
			pid, ok := ephemeralTartClonePID(tok, clonePrefix)
			if !ok {
				continue
			}
			if alive(pid) {
				continue
			}
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

// ephemeralTartClonePID reports whether name is an APPLEWORM-owned EPHEMERAL clone, i.e. a guest
// whose lifetime is bound to the `-<pid>` owner segment the minting component appended.
//
// This is the single derivation of "clone, not retained guest". It is shared by the
// delete-capable reaper (orphanCloneCandidates) and by the typed-inventory reconciliation
// check (tartInventoryReconciliationFromInventory) precisely so the two cannot drift: a name
// this predicate rejects is a RETAINED guest, which the reaper must never delete and the
// reconciliation must never hide. Long-lived named guests such as `appleworm-vm-25f71-yarr` have
// no numeric owner segment and are therefore retained, not ephemeral.
func ephemeralTartClonePID(name, clonePrefix string) (int, bool) {
	name = strings.TrimSpace(name)
	prefixes := []string{applewormEphemeralClonePrefix}
	if p := strings.TrimSpace(clonePrefix); p != "" && p+"-" != applewormEphemeralClonePrefix {
		prefixes = append(prefixes, p+"-")
	}
	owned := false
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			owned = true
			break
		}
	}
	if !owned {
		return 0, false
	}
	cut := strings.LastIndex(name, "-")
	if cut < 0 || cut == len(name)-1 {
		return 0, false
	}
	pid, err := strconv.Atoi(name[cut+1:])
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// pidAlive reports whether pid still names a live process. EPERM means the process exists
// but is owned by another user; only ESRCH (or a lookup failure) proves it is gone, so the
// ambiguous case is reported as ALIVE and the caller keeps the clone.
func pidAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return errors.Is(err, syscall.EPERM)
	}
	return true
}

func guestExec(vm string, secs int, command string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs)*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tart", "exec", vm, "sh", "-lc", command).CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return string(out), fmt.Errorf("guest command timed out after %ds: %w", secs, context.DeadlineExceeded)
	}
	return string(out), err
}

func guestPushFile(vm string, secs int, guestPath string, data []byte) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tart", "exec", "-i", vm, "sh", "-lc", "cat > "+shellQuote(guestPath))
	cmd.Env = tartCommandEnv(os.Environ())
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return string(out), fmt.Errorf("guest poc push timed out after %ds: %w", secs, context.DeadlineExceeded)
	}
	return string(out), err
}

func verifyVMOutputErrorEvidence(prefix, out string, err error) string {
	detail := strings.TrimSpace(out)
	if err != nil {
		errText := strings.TrimSpace(err.Error())
		if errText != "" && !strings.Contains(detail, errText) {
			if detail != "" {
				detail += "\n"
			}
			detail += errText
		}
	}
	if detail == "" {
		detail = "unknown error"
	}
	if strings.TrimSpace(prefix) == "" {
		return detail
	}
	return strings.TrimSpace(prefix) + ": " + detail
}

func verifyVMRunFailure(err error) (status, failureSubtype string) {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", "target-deadline"
	}
	return "run_error", ""
}

// waitGuestReachable polls the guest until `tart exec` responds (the VM finished
// booting/rebooting) or the deadline passes. Used to distinguish a kernel panic (guest
// reboots and comes back) from a permanent wedge, and to wait out a post-panic reboot
// before reading the .panic log.
func waitGuestReachable(name string, secs int) bool {
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(deadline) {
		if out, err := guestExec(name, 8, "echo vmok"); err == nil && strings.Contains(out, "vmok") {
			return true
		}
		time.Sleep(3 * time.Second)
	}
	return false
}

// isDoSVerdict reports whether a parsed .ips verdict is a recoverable DoS class (not a
// Gate-0 controlled-write artifact): NULL-deref, an OOB-read that faulted, or a wilderness
// fault. Such a crash is real but NEG unless steered into a controlled write or a leak.
func isDoSVerdict(v string) bool {
	switch v {
	case "null-deref-dos", "oob-read-dos", "wilderness-dos", "abort-dos", "kernel-panic-assertion-dos", "pac-control-flow-crash":
		return true
	}
	return false
}

func sanitizeName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	if p == "" {
		return "poc"
	}
	return p
}

func lastN(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

func clipVerifyVMEvidence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 240 {
		return s[:240]
	}
	return s
}

// verifyVMMaxConcurrent returns the number of Tart VMs that may run at the same
// time. Default to one guest: recent two-guest runs repeatedly reached IP-ready
// VMs whose Guest Agents were killed before environment proof completed.
// Operators can explicitly raise the cap on a larger or otherwise idle host.
// verifyVMMaxConcurrent is deliberately 1 by default.
//
// Raising it was attempted 2026-07-31 to relieve the measured 35.2% transient-infra rate, and
// reverted: concurrent tart base access is the documented root cause of `tart clone` utimes(2)
// EPERM, historically ~57% of ALL verify-vm failures (225 obs), reproducible only under the loop's
// concurrent runs. The observed fleet-full errors in that window were NOT capacity pressure -- they
// were one timed-out VM leaking the single slot because reapOrphanClones() ran after the
// fleet-capacity check rather than before it (fixed separately). Raising the cap would have masked
// that bug and re-opened a worse one. Operators can still opt in per-host via the env var.
// verifyVMRunSlotContention types run-slot / runtime-lock ADMISSION contention: another VM holds the
// slot, so the run never reached its target. It is learning.TartRunSlotSubtype, never tart-vm, which
// parks the calling lead as an absent resource until a resource delta or the 7-day re-probe.
func verifyVMRunSlotContention(res map[string]any, evidence string) {
	res["failure_subtype"] = learning.TartRunSlotSubtype
	res["pre_target"] = true
	res["evidence"] = evidence
}

func verifyVMMaxConcurrent() int {
	return labresources.EffectiveTartMaxConcurrent(labResourcesConfigPath(""))
}

func verifyVMRunLockTimeout() time.Duration {
	s := strings.TrimSpace(os.Getenv("APPLEWORM_VERIFY_VM_RUN_LOCK_TIMEOUT"))
	if s == "" {
		return 10 * time.Minute
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute {
		return 10 * time.Minute
	}
	return d
}

func verifyVMFleetSlotTimeout() time.Duration {
	s := strings.TrimSpace(os.Getenv("APPLEWORM_VERIFY_VM_FLEET_SLOT_TIMEOUT"))
	if s == "" {
		return 30 * time.Second
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 30 * time.Second
	}
	return d
}

type tartFleetInventory struct {
	Names   []string
	Running []string
}

func parseTartFleetInventory(out string) tartFleetInventory {
	inv := tartFleetInventory{}
	seenNames := map[string]bool{}
	seenRunning := map[string]bool{}
	addName := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seenNames[name] {
			return
		}
		seenNames[name] = true
		inv.Names = append(inv.Names, name)
	}
	addRunning := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seenRunning[name] {
			return
		}
		addName(name)
		seenRunning[name] = true
		inv.Running = append(inv.Running, name)
	}

	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err == nil {
		for _, row := range rows {
			name := firstTartRowString(row, "Name", "name")
			state := strings.ToLower(firstTartRowString(row, "State", "state", "Status", "status"))
			addName(name)
			if state == "running" {
				addRunning(name)
			}
		}
		sort.Strings(inv.Names)
		sort.Strings(inv.Running)
		return inv
	}

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		state := strings.ToLower(fields[len(fields)-1])
		var name string
		if len(fields) >= 2 && (strings.EqualFold(fields[0], "local") || strings.EqualFold(fields[0], "oci")) {
			name = fields[1]
		}
		for _, tok := range fields {
			if name != "" {
				break
			}
			if looksLikeTartVMName(tok) {
				name = tok
				break
			}
		}
		if name == "" {
			continue
		}
		addName(name)
		if state == "running" {
			addRunning(name)
		}
	}
	sort.Strings(inv.Names)
	sort.Strings(inv.Running)
	return inv
}

func firstTartRowString(row map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := row[key]; ok {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func tartFleetInventoryFromCommand(tart func(int, ...string) (string, error)) (tartFleetInventory, string, error) {
	if tart == nil {
		return tartFleetInventory{}, "", fmt.Errorf("missing tart command")
	}
	out, err := tart(8, "list", "--format", "json")
	if err != nil || strings.TrimSpace(out) == "" {
		fallback, ferr := tart(8, "list")
		if ferr != nil && strings.TrimSpace(fallback) == "" {
			if err != nil {
				return tartFleetInventory{}, strings.TrimSpace(out + fallback), fmt.Errorf("%v; fallback: %v", err, ferr)
			}
			return tartFleetInventory{}, strings.TrimSpace(out + fallback), ferr
		}
		out = fallback
	}
	return parseTartFleetInventory(out), out, nil
}

func waitForTartFleetRunCapacity(maxRunning int, timeout time.Duration, tart func(int, ...string) (string, error), sleep func(time.Duration), now func() time.Time) (string, error) {
	if maxRunning <= 0 {
		maxRunning = 2
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	if now == nil {
		now = time.Now
	}
	deadline := now().Add(timeout)
	for {
		inv, raw, err := tartFleetInventoryFromCommand(tart)
		if err != nil {
			evidence := "tart fleet inventory unavailable"
			if strings.TrimSpace(raw) != "" {
				evidence += ": " + strings.Join(strings.Fields(raw), " ")
			}
			return evidence, fmt.Errorf("%s: %w", evidence, err)
		}
		running := len(inv.Running)
		if running < maxRunning {
			runningNames := strings.Join(inv.Running, ",")
			if runningNames == "" {
				runningNames = "-"
			}
			return fmt.Sprintf("tart fleet slots available: running_vms=%d cap=%d running=%s", running, maxRunning, runningNames), nil
		}
		evidence := fmt.Sprintf("tart fleet full: running_vms=%d cap=%d running=%s", running, maxRunning, strings.Join(inv.Running, ","))
		if timeout <= 0 || !now().Before(deadline) {
			return evidence, fmt.Errorf("%s", evidence)
		}
		pause := 2 * time.Second
		if remaining := deadline.Sub(now()); remaining < pause {
			pause = remaining
		}
		if pause <= 0 {
			return evidence, fmt.Errorf("%s", evidence)
		}
		sleep(pause)
	}
}

// lockVerifyVMRunSlot acquires one of N cross-process flock slots, returning an
// unlock function. It prevents Tart fleet contention by capping the number of
// concurrent running VMs. Use the same stable root as every Tart lifecycle lock:
// launchd, sudo, and interactive processes can have different TMPDIR values and
// must not receive independent capacity pools.
func lockVerifyVMRunSlot(maxSlots int, timeout time.Duration) (func(), error) {
	lockDir := tartLockPath("appleworm-verify-vm-run-slots")
	_ = os.MkdirAll(lockDir, 0o700)

	tryLock := func(slot int) (*os.File, bool) {
		path := filepath.Join(lockDir, fmt.Sprintf("slot-%d.lock", slot))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, false
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			return nil, false
		}
		return f, true
	}

	// Advertise a waiter so base-build scripts (tart-cve-victim-stage.sh) do not take the
	// slot ahead of a queued conversion. The marker is pid-keyed and removed on return.
	waiterDir := tartLockPath("appleworm-verify-vm-waiters")
	waiterPath := filepath.Join(waiterDir, fmt.Sprintf("%d.waiting", os.Getpid()))
	waiterWritten := false
	clearWaiter := func() {
		if waiterWritten {
			_ = os.Remove(waiterPath)
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		for i := 0; i < maxSlots; i++ {
			if f, ok := tryLock(i); ok {
				clearWaiter()
				return func() {
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
				}, nil
			}
		}
		if !waiterWritten {
			_ = os.MkdirAll(waiterDir, 0o700)
			if os.WriteFile(waiterPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600) == nil {
				waiterWritten = true
			}
		}
		if time.Now().After(deadline) {
			clearWaiter()
			return nil, fmt.Errorf("no verify-vm run slot available within %v (cap=%d)", timeout, maxSlots)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// lockVerifyVMRuntime acquires the host-wide APPLEWORM Tart runtime VM lock. It must be
// held for the entire time a verify-vm clone is running. When preempt is true, any
// running APPLEWORM-owned VM is stopped before returning, enabling SIP-state switching
// while keeping exactly one APPLEWORM VM running at a time.
func lockVerifyVMRuntime(preempt bool, timeout time.Duration, tart func(int, ...string) (string, error)) (func(), error) {
	lockDir := tartLockPath("appleworm-tart-runtime.lock.d")
	_ = os.MkdirAll(filepath.Dir(lockDir), 0o700)
	ownerPath := filepath.Join(lockDir, "owner.pid")

	tryLock := func() bool {
		if err := os.Mkdir(lockDir, 0o700); err != nil {
			return false
		}
		if err := os.WriteFile(ownerPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
			_ = os.Remove(lockDir)
			return false
		}
		return true
	}

	release := func() {
		_ = os.Remove(ownerPath)
		_ = os.Remove(lockDir)
	}

	deadline := time.Now().Add(timeout)
	for {
		if tryLock() {
			if preempt {
				_ = stopRunningAPPLEWORMVMs(tart)
			}
			return release, nil
		}
		owner, _ := os.ReadFile(ownerPath)
		pid, _ := strconv.Atoi(strings.TrimSpace(string(owner)))
		if pid > 0 {
			if proc, err := os.FindProcess(pid); err == nil && proc.Signal(syscall.Signal(0)) == nil {
				if time.Now().After(deadline) {
					return nil, fmt.Errorf("Tart runtime VM lock unavailable within %v; live owner pid=%d", timeout, pid)
				}
				time.Sleep(250 * time.Millisecond)
				continue
			}
		}
		_ = os.Remove(ownerPath)
		_ = os.Remove(lockDir)
		time.Sleep(25 * time.Millisecond)
	}
}

// stopRunningAPPLEWORMVMs stops every running APPLEWORM-owned Tart VM and waits for them to
// disappear. It is best-effort: failures are logged in the returned evidence string
// but do not abort the caller, because the caller's own verify path will surface any
// real problem.
func stopRunningAPPLEWORMVMs(tart func(int, ...string) (string, error)) string {
	if tart == nil {
		return "no tart command"
	}
	var evidence []string
	stopList := func() []string {
		out, err := tart(8, "list", "--format", "json")
		if err != nil {
			return nil
		}
		inv := parseTartFleetInventory(out)
		var names []string
		for _, name := range inv.Running {
			if strings.HasPrefix(name, "appleworm-") {
				names = append(names, name)
			}
		}
		return names
	}

	names := stopList()
	for _, name := range names {
		if _, err := tart(30, "stop", name); err != nil {
			evidence = append(evidence, fmt.Sprintf("stop %s failed: %v", name, err))
		} else {
			evidence = append(evidence, fmt.Sprintf("stopped %s", name))
		}
	}

	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if len(stopList()) == 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	return strings.Join(evidence, "; ")
}

// verifyVMRecordsTartSIPOnGuestExec reports whether a verify-vm run speaks for
// the live SIP-on Tart capability: only a configured SIP-on base selected via
// -sip-on, never an explicit one-off -base (e.g. a historical cve-victim).
func verifyVMRecordsTartSIPOnGuestExec(wantSIP string, explicitBase bool) bool {
	return !explicitBase && strings.EqualFold(strings.TrimSpace(wantSIP), "on")
}

// recordVerifyVMTartSIPOnGuestExec persists the measured capability when the
// run qualifies. Callers pass false only for base/guest infrastructure
// failures, never for lead-specific PoC outcomes.
func recordVerifyVMTartSIPOnGuestExec(wantSIP string, explicitBase, ok bool) {
	if !verifyVMRecordsTartSIPOnGuestExec(wantSIP, explicitBase) {
		return
	}
	_ = learning.RecordTartSIPOnGuestExecCapability(ok, time.Now())
}

// verifyVMDiagnosticIsJetsam reports whether a persisted diagnostic is a guest JetsamEvent report.
func verifyVMDiagnosticIsJetsam(path string) bool {
	return strings.Contains(filepath.Base(strings.TrimSpace(path)), "_JetsamEvent-")
}
