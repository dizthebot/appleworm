package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

type doctorHostOS struct {
	Version string
	Build   string
}

type tartVMInventory struct {
	Names          map[string]bool
	Running        map[string]bool
	ManagedRunning map[string]bool
	// ActiveBuilds names final-name guests currently owned by the Tart IPSW Packer
	// producer. They are not stale inventory until that producer exits.
	ActiveBuilds map[string]bool
	// Guests carries the per-guest physical detail `tart list --format json` reports.
	// It is populated only on the JSON path; the plain-text fallback leaves it empty and
	// reconciliation then reports the guest with unknown size/idle rather than hiding it.
	Guests map[string]tartGuest
}

// tartGuest is the physical state of one Tart guest as the host reports it, independent of
// whether the typed lab inventory knows the guest exists.
type tartGuest struct {
	Name        string
	SizeGB      int
	Running     bool
	Accessed    time.Time
	HasAccessed bool
}

type tartContainmentSourceAudit struct {
	RawTartRunBackgroundBan bool
	VerifyVMBackedPocRunner bool
	ScrubbedPocRunnerEnv    bool
}

var tartRefreshBlockerPath = "work/tart-base-refresh.blocker.json"

const tartVerifyVMSmokeMaxAge = 24 * time.Hour
const tartHostExactGuestAgentSourceVerifyFailed = "host-exact-guest-agent-source-verify-failed"

type tartRefreshBlocker struct {
	Class       string `json:"class"`
	HostVersion string `json:"host_version"`
	HostBuild   string `json:"host_build"`
	Reason      string `json:"reason"`
	NextAction  string `json:"next_action"`
}

func doctorTartVMHealth() (bool, bool, string) {
	res, err := loadLabResources("")
	if err != nil {
		return false, true, "lab resources unavailable: " + err.Error()
	}
	if _, err := exec.LookPath("tart"); err != nil {
		return false, true, "tart binary unavailable: " + err.Error()
	}
	listOut, listErr := runDoctorCommand(12*time.Second, "tart", "list", "--format", "json")
	if listErr != nil || strings.TrimSpace(listOut) == "" {
		fallbackOut, fallbackErr := runDoctorCommand(12*time.Second, "tart", "list")
		if fallbackErr != nil {
			return false, true, fmt.Sprintf("tart list failed: %v; fallback failed: %v", listErr, fallbackErr)
		}
		listOut = fallbackOut
	}
	inv := parseTartVMInventory(listOut)
	inv.ActiveBuilds = activeTartBaseBuilds()
	host := readDoctorHostOS()
	return tartVMHealthFromInventory(res, inv, host)
}

// tartRetainedGuestIdleWindow is how long an IN-FLIGHT LIFECYCLE guest may sit idle before
// reconciliation stops believing its lifecycle is still running and reports it as retained.
//
// It is NOT a general freshness grace. It was one, and that was the defect: the grace keyed on
// last-ACCESS, and a retained guest's access time is refreshed by the loop's own repeated failed
// attempts to use it, so the more a guest was needed the more reliably the check hid it. On the
// M2 the two guests the whole lab-base-absent blocker class is parked on (`appleworm-vm-25f71-yarr`,
// `appleworm-vm-25e253-jsc-b4c9`, ~23 GB each) were named by this check while idle for 18 days and
// then vanished from it once traffic resumed, with nothing about them having changed. Freshness
// is now only meaningful for names the base-refresh lifecycle actually mints.
const tartRetainedGuestIdleWindow = 24 * time.Hour

// tartInFlightLifecycleGuestNamePattern is the ONE derivation of "this guest name belongs to a
// base lifecycle that may still be running", mirrored from its only producer,
// scripts/tart-base-refresh.sh, which mints exactly these two shapes while building a
// replacement SIP base (`safe_delete_candidate`, scripts/tart-base-refresh.sh:329):
//
//	macos-<version>-<build>-sip{on,off}.candidate.<token>
//	appleworm-refresh-macos-<version>-<build>-sip{on,off}.<token>
//
// A guest whose name does not match is a RETAINED guest by construction. It is deliberately
// narrower than the shell's delete-protection regex (line 381), which also protects the bare
// managed base names: a bare managed name that is missing from tart.bases is exactly the stale
// drift this reconciliation exists to surface, so it must never be granted a lifecycle grace.
var tartInFlightLifecycleGuestNamePattern = regexp.MustCompile(`^(?:macos-.+-sip(?:on|off)\.candidate\..+|appleworm-refresh-macos-.+-sip(?:on|off)\..+)$`)

func tartInFlightLifecycleGuestName(name string) bool {
	return tartInFlightLifecycleGuestNamePattern.MatchString(strings.TrimSpace(name))
}

func doctorTartInventoryReconciliation() (bool, bool, string) {
	res, err := loadLabResources("")
	if err != nil {
		return false, true, "lab resources unavailable: " + err.Error()
	}
	if _, err := exec.LookPath("tart"); err != nil {
		return false, true, "tart binary unavailable: " + err.Error()
	}
	listOut, listErr := runDoctorCommand(12*time.Second, "tart", "list", "--format", "json")
	if listErr != nil || strings.TrimSpace(listOut) == "" {
		fallbackOut, fallbackErr := runDoctorCommand(12*time.Second, "tart", "list")
		if fallbackErr != nil {
			return false, true, fmt.Sprintf("tart list failed: %v; fallback failed: %v", listErr, fallbackErr)
		}
		listOut = fallbackOut
	}
	return tartInventoryReconciliationFromInventory(res, parseTartVMInventory(listOut), time.Now())
}

// tartInventoryReconciliationFromInventory reconciles the PHYSICAL Tart guest list against the
// TYPED lab inventory in config/lab-resources.yaml.
//
// Nothing else in APPLEWORM closes this loop. Tart VM health audits only the guests the config
// already names, so a real installed guest that the config does not name is invisible: it can
// neither be used (the hunter contract forbids `verify-vm -base <name>` without typed
// tart.bases metadata, and records transient-infra/lab-base-absent instead) nor be noticed.
// Observed on the M2 at head 7c779f57: `appleworm-vm-25f71-yarr` (macOS 26.5/25F71) and
// `appleworm-vm-25e253-jsc-b4c9` (macOS 26.4.1/25E253) held ~23 GB each for 17-19 idle days while
// 13 overseer source requests (oldest 32 d) and a large block of variant-diff escalations were
// parked on "exact 25F71/25E253 role=cve-victim base absent from LAB INVENTORY". Two prior
// interventions tried to PROTECT such a base from the reaper and measured NO-HELP, because
// protection never was the binding constraint: registration was.
//
// The check is a WARNING, not a hard blocker. An unreconciled guest does not make the current
// lab unsafe; it makes the typed inventory unfalsifiable. The resolution is always one of two
// typed acts: register the guest with build metadata proven by an external oracle, or delete
// it.
func tartInventoryReconciliationFromInventory(res labresources.Resources, inv tartVMInventory, now time.Time) (bool, bool, string) {
	registered := map[string]bool{}
	mark := func(name string) {
		if name = strings.TrimSpace(name); name != "" {
			registered[name] = true
		}
	}
	for _, base := range res.Tart.Bases {
		mark(base.Name)
	}
	for _, name := range res.Tart.ProtectedBases {
		mark(name)
	}
	mark(res.SIPOnBase())
	mark(res.SIPOffBase())
	mark(res.SIPOffFallbackBase())

	clonePrefix := strings.TrimSpace(res.Tart.ClonePrefix)
	names := make([]string, 0, len(inv.Names))
	for name := range inv.Names {
		names = append(names, name)
	}
	sort.Strings(names)

	var unregistered []string
	ephemeral := 0
	for _, name := range names {
		if registered[name] {
			continue
		}
		if _, isClone := ephemeralTartClonePID(name, clonePrefix); isClone {
			ephemeral++
			continue
		}
		guest, hasGuest := inv.Guests[name]
		if inv.Running[name] || guest.Running {
			continue
		}
		if tartInFlightLifecycleGuestName(name) && hasGuest && guest.HasAccessed && now.Sub(guest.Accessed) < tartRetainedGuestIdleWindow {
			continue
		}
		detail := name
		var attrs []string
		if hasGuest && guest.SizeGB > 0 {
			attrs = append(attrs, fmt.Sprintf("size=%dGB", guest.SizeGB))
		}
		if hasGuest && guest.HasAccessed {
			attrs = append(attrs, fmt.Sprintf("idle=%dd", int(now.Sub(guest.Accessed).Hours()/24)))
		}
		if len(attrs) > 0 {
			detail += "(" + strings.Join(attrs, ",") + ")"
		}
		unregistered = append(unregistered, detail)
	}

	summary := fmt.Sprintf("host_guests=%d typed_bases=%d ephemeral_clones=%d", len(names), len(registered), ephemeral)
	if len(unregistered) == 0 {
		return true, false, summary + " | every retained host guest is named in tart.bases"
	}
	return false, false, fmt.Sprintf("%s | unregistered_retained=%s | a retained guest absent from tart.bases can never satisfy a lab-base-absent blocker: either register it with `appleworm-mem lab-resources -register-protected-tart-base` (which refuses unless the BOOTED guest answers `tart exec` and its own sw_vers/csrutil match the claimed build and SIP), or delete it. A guest that cannot answer `tart exec` is not registrable at any confidence level, because verify-vm drives every typed base through the guest agent",
		summary, strings.Join(unregistered, "; "))
}

func doctorTartContainmentPosture() (bool, bool, string) {
	res, err := loadLabResources("")
	if err != nil {
		return false, true, "lab resources unavailable: " + err.Error()
	}
	if _, err := exec.LookPath("tart"); err != nil {
		return false, true, "tart binary unavailable: " + err.Error()
	}
	listOut, listErr := runDoctorCommand(12*time.Second, "tart", "list", "--format", "json")
	if listErr != nil || strings.TrimSpace(listOut) == "" {
		fallbackOut, fallbackErr := runDoctorCommand(12*time.Second, "tart", "list")
		if fallbackErr != nil {
			return false, true, fmt.Sprintf("tart list failed: %v; fallback failed: %v", listErr, fallbackErr)
		}
		listOut = fallbackOut
	}
	inv := parseTartVMInventory(listOut)
	inv.ManagedRunning = managedVerifyVMRunningClones()
	return tartVMContainmentPostureFromInventory(res, inv, auditTartContainmentSource("."))
}

func auditTartContainmentSource(root string) tartContainmentSourceAudit {
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		return string(b)
	}
	contracts := read(root + "/runner/hunter-contracts.mjs")
	tartRunner := read(root + "/internal/runners/pocrunner/tart.go")
	contractLower := strings.ToLower(contracts)
	return tartContainmentSourceAudit{
		RawTartRunBackgroundBan: strings.Contains(contractLower, "never invoke raw") &&
			strings.Contains(contractLower, "tart run") &&
			strings.Contains(contractLower, "background") &&
			strings.Contains(contractLower, "verify-vm"),
		VerifyVMBackedPocRunner: strings.Contains(tartRunner, "verify-vm") &&
			strings.Contains(tartRunner, "NewTartRunner"),
		ScrubbedPocRunnerEnv: strings.Contains(tartRunner, "shared.ScrubEnv"),
	}
}

func readDoctorHostOS() doctorHostOS {
	version, _ := runDoctorCommand(4*time.Second, "sw_vers", "-productVersion")
	build, _ := runDoctorCommand(4*time.Second, "sw_vers", "-buildVersion")
	return doctorHostOS{
		Version: strings.TrimSpace(version),
		Build:   strings.TrimSpace(build),
	}
}

func runDoctorCommand(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), ctx.Err()
	}
	return string(out), err
}

func parseTartVMInventory(out string) tartVMInventory {
	inv := tartVMInventory{Names: map[string]bool{}, Running: map[string]bool{}, ManagedRunning: map[string]bool{}, ActiveBuilds: map[string]bool{}, Guests: map[string]tartGuest{}}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err == nil {
		for _, row := range rows {
			state := strings.ToLower(strings.TrimSpace(firstTartInventoryString(row, "state", "State", "status", "Status")))
			for _, key := range []string{"name", "Name"} {
				if name, ok := row[key].(string); ok {
					name = strings.TrimSpace(name)
					if name != "" {
						inv.Names[name] = true
						running := state == "running"
						if flag, ok := row["Running"].(bool); ok {
							running = running || flag
						}
						if running {
							inv.Running[name] = true
						}
						guest := tartGuest{Name: name, Running: running}
						if size, ok := row["Size"].(float64); ok {
							guest.SizeGB = int(size)
						}
						if accessed := strings.TrimSpace(firstTartInventoryString(row, "Accessed", "accessed")); accessed != "" {
							if ts, err := time.Parse(time.RFC3339, accessed); err == nil {
								guest.Accessed = ts
								guest.HasAccessed = true
							}
						}
						inv.Guests[name] = guest
					}
				}
			}
		}
		return inv
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		running := false
		for _, tok := range fields {
			if strings.EqualFold(tok, "running") {
				running = true
				break
			}
		}
		for _, tok := range fields {
			if looksLikeTartVMName(tok) {
				inv.Names[tok] = true
				if running {
					inv.Running[tok] = true
				}
			}
		}
	}
	return inv
}

var tartPackerBuildRe = regexp.MustCompile(`(?m)^\s*(?:\S*/)?packer\s+build\b[^\n]*\s(?:\S*/)?scripts/tart-sipon-ipsw\.pkr\.hcl(?:\s|$)`)
var tartPackerVMNameRe = regexp.MustCompile(`(?:^|\s)-var(?:=|\s+)vm_name=([^\s]+)`)

func activeTartBaseBuilds() map[string]bool {
	out, err := runDoctorCommand(5*time.Second, "ps", "-axo", "command=")
	if err != nil {
		return map[string]bool{}
	}
	return activeTartBaseBuildsFromPS(out)
}

func activeTartBaseBuildsFromPS(out string) map[string]bool {
	active := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if !tartPackerBuildRe.MatchString(line) {
			continue
		}
		match := tartPackerVMNameRe.FindStringSubmatch(line)
		if len(match) != 2 {
			continue
		}
		name := strings.TrimSpace(match[1])
		if isManagedMacOSSIPBaseName(name) {
			active[name] = true
		}
	}
	return active
}

type doctorProcessRow struct {
	PPID string
	Cmd  string
}

var tartRunCloneRe = regexp.MustCompile(`\btart\s+run\s+(appleworm-vm-[^\s]+)`)
var psRowRe = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(.*)$`)

func managedVerifyVMRunningClones() map[string]bool {
	out, err := runDoctorCommand(5*time.Second, "ps", "-axo", "pid=,ppid=,command=")
	if err != nil {
		return map[string]bool{}
	}
	return managedVerifyVMRunningClonesFromPS(out)
}

func managedVerifyVMRunningClonesFromPS(out string) map[string]bool {
	procs := map[string]doctorProcessRow{}
	for _, line := range strings.Split(out, "\n") {
		m := psRowRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		procs[m[1]] = doctorProcessRow{PPID: m[2], Cmd: m[3]}
	}
	managed := map[string]bool{}
	for pid, row := range procs {
		m := tartRunCloneRe.FindStringSubmatch(row.Cmd)
		if len(m) != 2 {
			continue
		}
		if processHasVerifyVMAncestor(pid, procs) {
			managed[m[1]] = true
		}
	}
	return managed
}

func processHasVerifyVMAncestor(pid string, procs map[string]doctorProcessRow) bool {
	for hops := 0; hops < 16; hops++ {
		row, ok := procs[pid]
		if !ok {
			return false
		}
		cmd := strings.ToLower(row.Cmd)
		if strings.Contains(cmd, "appleworm-mem") && strings.Contains(cmd, "verify-vm") {
			return true
		}
		if row.PPID == "" || row.PPID == "0" || row.PPID == pid {
			return false
		}
		pid = row.PPID
	}
	return false
}

func firstTartInventoryString(row map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := row[key].(string); ok {
			return v
		}
	}
	return ""
}

func looksLikeTartVMName(tok string) bool {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return false
	}
	low := strings.ToLower(tok)
	switch low {
	case "source", "name", "state", "status", "disk", "size", "macos", "running", "stopped", "suspended":
		return false
	}
	return strings.Contains(low, "macos-") || strings.HasPrefix(low, "appleworm-")
}

func tartVMHealthFromInventory(res labresources.Resources, inv tartVMInventory, host doctorHostOS) (bool, bool, string) {
	// SIP bases are judged against the verification target, which is the live host unless
	// lab resources pin it. The pin exists so a host staged onto a developer beta for
	// variant diffing does not drag runtime evidence off shipping software.
	target := host
	targetPinned := false
	if pinVersion, pinBuild := res.VerificationTarget(); pinVersion != "" && pinBuild != "" {
		target = doctorHostOS{Version: pinVersion, Build: pinBuild}
		targetPinned = true
	}
	baseByName := map[string]labresources.Base{}
	for _, base := range res.Tart.Bases {
		name := strings.TrimSpace(base.Name)
		if name != "" {
			baseByName[name] = base
		}
	}
	protected := map[string]bool{}
	for _, name := range res.Tart.ProtectedBases {
		name = strings.TrimSpace(name)
		if name != "" {
			protected[name] = true
		}
	}
	type expectedBase struct {
		Name string
		SIP  string
		Role string
	}
	expected := []expectedBase{
		{Name: strings.TrimSpace(res.Tart.SIPOnBase), SIP: "on", Role: "sip-on"},
		{Name: strings.TrimSpace(res.Tart.SIPOffBase), SIP: "off", Role: "sip-off"},
	}
	selected := map[string]bool{}
	for _, exp := range expected {
		if exp.Name != "" {
			selected[exp.Name] = true
		}
	}
	var blockers []string
	var warnings []string
	var optionalUnready []string
	var summaries []string
	refreshRoutableWarning := false
	for name := range protected {
		if selected[name] {
			continue
		}
		if registeredProtectedCVEVictimBase(baseByName, protected, name) {
			if !inv.Names[name] {
				blockers = append(blockers, name+" protected CVE-victim base missing from tart list")
			} else if blocker := tartVerifyVMSmokeBlocker(name, time.Now()); blocker != "" {
				optionalUnready = append(optionalUnready, blocker)
			}
			continue
		}
		blockers = append(blockers, fmt.Sprintf("%s is protected but not selected and lacks complete role=cve-victim metadata", name))
	}
	for name := range inv.Names {
		// A base that is REGISTERED in tart.bases as a protected role=cve-victim is a
		// deliberate historical victim, not stale drift, so the host-exact rule does not
		// apply to it. Without this exemption the standard `macos-<version>-<build>-sip*`
		// name is unusable for any pre-fix victim base: registering the very base that the
		// lab-base-absent blocker class keeps asking for would turn doctor red, and the only
		// way to satisfy both was an off-convention name. Unregistered non-host-exact
		// managed SIP bases are still hard blockers below.
		if inv.ActiveBuilds[name] && inv.Running[name] {
			summaries = append(summaries, "active_build="+name)
			continue
		}
		if isManagedMacOSSIPBaseName(name) && !hostExactManagedMacOSSIPBaseName(name, target) &&
			!registeredProtectedCVEVictimBase(baseByName, protected, name) {
			blockers = append(blockers, fmt.Sprintf("%s is an unselected/stale APPLEWORM-managed macOS SIP base; APPLEWORM only allows target-exact %s/%s Tart bases",
				name, emptyDoctorField(target.Version), emptyDoctorField(target.Build)))
		}
	}
	for _, exp := range expected {
		if exp.Name == "" {
			blockers = append(blockers, exp.Role+" base unset in lab resources")
			continue
		}
		summary := exp.Name
		if inv.Names[exp.Name] {
			summary += " present"
		} else {
			blockers = append(blockers, exp.Name+" missing from tart list")
			summary += " MISSING"
		}
		if !protected[exp.Name] {
			blockers = append(blockers, exp.Name+" not listed in tart.protected_bases")
		}
		meta, ok := baseByName[exp.Name]
		if !ok {
			blockers = append(blockers, exp.Name+" missing tart.bases metadata; cannot prove host-exact base")
			summaries = append(summaries, summary)
			continue
		}
		if got := strings.ToLower(strings.TrimSpace(meta.SIP)); got != exp.SIP {
			blockers = append(blockers, fmt.Sprintf("%s metadata sip=%q want %s", exp.Name, got, exp.SIP))
		}
		if !strings.EqualFold(strings.TrimSpace(meta.Status), "protected") {
			blockers = append(blockers, exp.Name+" metadata status is not protected")
		}
		if target.Version != "" && strings.TrimSpace(meta.MacOSVersion) != "" && strings.TrimSpace(meta.MacOSVersion) != target.Version {
			blockers = append(blockers, fmt.Sprintf("%s macOS version %s != target %s", exp.Name, strings.TrimSpace(meta.MacOSVersion), target.Version))
		}
		if target.Build != "" && strings.TrimSpace(meta.Build) != "" && strings.TrimSpace(meta.Build) != target.Build {
			blockers = append(blockers, fmt.Sprintf("%s build %s != target %s", exp.Name, strings.TrimSpace(meta.Build), target.Build))
		}
		if inv.Names[exp.Name] {
			if issue, hard, refreshRoutable := tartVerifyVMSmokeIssue(exp.Name, time.Now()); issue != "" {
				if hard {
					blockers = append(blockers, issue)
				} else {
					warnings = append(warnings, issue)
					refreshRoutableWarning = refreshRoutableWarning || refreshRoutable
				}
			}
		}
		summary += fmt.Sprintf(" sip=%s macOS=%s build=%s", strings.TrimSpace(meta.SIP), strings.TrimSpace(meta.MacOSVersion), strings.TrimSpace(meta.Build))
		summaries = append(summaries, summary)
	}
	// Host drift: the live host differs from the verification target. Without an
	// exemption this is a hard blocker because managed Tart SIP bases cannot match.
	// With a matching host-exact exemption it is downgraded to a warning; the
	// exemption lapses automatically when the host moves to another build.
	hostDrift := host.Version != "" && host.Build != "" && (host.Version != target.Version || host.Build != target.Build)
	if hostDrift {
		if res.HostExactExemptionActive(host.Version, host.Build) {
			warnings = append(warnings, res.HostExactExemptionDetail())
		} else {
			blockers = append(blockers, fmt.Sprintf("host drift: live host %s/%s does not match verification target %s/%s; managed Tart SIP bases must be host-exact or covered by host_exact_exemption",
				host.Version, host.Build, emptyDoctorField(target.Version), emptyDoctorField(target.Build)))
		}
	}

	var details []string
	if host.Version != "" || host.Build != "" {
		details = append(details, fmt.Sprintf("host=%s/%s", emptyDoctorField(host.Version), emptyDoctorField(host.Build)))
	}
	if targetPinned {
		// Never let the pin be silent: it moves runtime evidence off the live host, so it
		// has to be visible in the same line an operator reads to trust the lane.
		pin := fmt.Sprintf("verification-target=%s/%s (pinned)", emptyDoctorField(target.Version), emptyDoctorField(target.Build))
		if reason := res.VerificationTargetReason(); reason != "" {
			pin += " reason=" + reason
		}
		details = append(details, pin)
	}
	if len(summaries) > 0 {
		details = append(details, "configured="+strings.Join(summaries, "; "))
	}
	if len(blockers) > 0 {
		sort.Strings(blockers)
		details = append(details, "blockers="+strings.Join(blockers, "; "))
	}
	if len(warnings) > 0 {
		sort.Strings(warnings)
		details = append(details, "warnings="+strings.Join(warnings, "; "))
	}
	if len(optionalUnready) > 0 {
		sort.Strings(optionalUnready)
		details = append(details, "optional_unready="+strings.Join(optionalUnready, "; "))
	}
	routedBlocker, routedBlockerOK := tartRefreshBlockerForHost(host)
	if len(blockers) > 0 || refreshRoutableWarning {
		if routedBlockerOK {
			details = append(details, tartRefreshBlockerContextString(routedBlocker))
		}
	}
	ok := len(blockers) == 0 && len(warnings) == 0
	hard := len(blockers) > 0
	if hard && tartRefreshBlockerNonHardForDoctor(routedBlocker, routedBlockerOK) {
		hard = false
	}
	if len(details) == 0 {
		details = append(details, "no configured Tart bases found")
	}
	return ok, hard, strings.Join(details, " | ")
}

func tartVMContainmentPostureFromInventory(res labresources.Resources, inv tartVMInventory, audit tartContainmentSourceAudit) (bool, bool, string) {
	var blockers []string
	var warnings []string
	var details []string

	if err := res.Validate(); err != nil {
		blockers = append(blockers, err.Error())
	}
	profiles := res.TartVMProfiles()
	var profileIDs []string
	for _, profile := range profiles {
		id := strings.TrimSpace(profile.ID)
		if id == "" {
			continue
		}
		profileIDs = append(profileIDs, id)
		if len(profile.HostShares) > 0 {
			blockers = append(blockers, fmt.Sprintf("tart profile %q host_shares forbidden", id))
		}
	}
	if len(profileIDs) > 0 {
		details = append(details, "profiles="+strings.Join(profileIDs, ","))
	}

	if !audit.RawTartRunBackgroundBan {
		blockers = append(blockers, "raw tart run background ban missing")
	}
	if !audit.VerifyVMBackedPocRunner {
		blockers = append(blockers, "pocRunner Tart provider is not verify-vm backed")
	} else {
		details = append(details, "pocRunner=tart->verify-vm")
	}
	if !audit.ScrubbedPocRunnerEnv {
		blockers = append(blockers, "pocRunner Tart provider does not scrub command environment")
	} else {
		details = append(details, "env=scrubbed")
	}

	protected := map[string]bool{}
	for _, name := range res.ProtectedTartBases() {
		protected[name] = true
	}
	clonePrefix := strings.TrimSpace(res.Tart.ClonePrefix)
	var unmanaged []string
	for name := range inv.Running {
		if clonePrefix == "" || !strings.HasPrefix(name, clonePrefix) {
			continue
		}
		if protected[name] {
			continue
		}
		if inv.ManagedRunning[name] {
			continue
		}
		unmanaged = append(unmanaged, name)
	}
	if len(unmanaged) > 0 {
		sort.Strings(unmanaged)
		warnings = append(warnings, "unmanaged_running_clones="+strings.Join(unmanaged, ","))
	}

	if len(blockers) > 0 {
		sort.Strings(blockers)
		details = append(details, "blockers="+strings.Join(blockers, "; "))
	}
	if len(warnings) > 0 {
		sort.Strings(warnings)
		details = append(details, "warnings="+strings.Join(warnings, "; "))
	}
	ok := len(blockers) == 0 && len(warnings) == 0
	hard := len(blockers) > 0
	if len(details) == 0 {
		details = append(details, "no containment metadata available")
	}
	return ok, hard, strings.Join(details, " | ")
}

func tartVerifyVMSmokeIssue(base string, now time.Time) (string, bool, bool) {
	rec, ok := latestTartVerifyVMSmokeObservation(base)
	if !ok {
		return fmt.Sprintf("%s has no verify-vm smoke observation; run appleworm-mem verify-vm against the selected base before treating Tart as healthy", base), true, false
	}
	age := now.Sub(time.Unix(rec.Unix, 0))
	if rec.Unix <= 0 || age < 0 {
		age = tartVerifyVMSmokeMaxAge + time.Second
	}
	if age > tartVerifyVMSmokeMaxAge {
		return fmt.Sprintf("%s latest verify-vm smoke is stale age=%s max=%s", base, age.Round(time.Second), tartVerifyVMSmokeMaxAge), true, false
	}
	outcome := strings.ToLower(strings.TrimSpace(rec.Outcome))
	if outcome != "completed_no_crash" {
		if (tartVerifyVMSmokeResourceContention(rec) || tartVerifyVMSmokeGuestReadinessTransient(rec) ||
			(rec.PreTarget && strings.EqualFold(strings.TrimSpace(rec.FailureSubtype), "harness-signal"))) && tartVerifyVMSmokeHasRecentHealthy(base, now) {
			return "", false, false
		}
		if tartVerifyVMSmokeResourceContention(rec) {
			if rec.PreTarget {
				return "", false, false
			}
			return fmt.Sprintf("%s latest verify-vm smoke resource contention failure_subtype=%s outcome=%s id=%s evidence=%s", base, emptyDoctorField(strings.ToLower(strings.TrimSpace(rec.FailureSubtype))), emptyDoctorField(outcome), strings.TrimSpace(rec.ID), compactDoctorDetail(rec.OracleResult, 220)), false, false
		}
		if tartVerifyVMSmokeGuestReadinessTransient(rec) {
			return fmt.Sprintf("%s latest verify-vm smoke guest-readiness transient outcome=%s id=%s evidence=%s", base, emptyDoctorField(outcome), strings.TrimSpace(rec.ID), compactDoctorDetail(rec.OracleResult, 220)), false, true
		}
		return fmt.Sprintf("%s latest verify-vm smoke outcome=%s id=%s evidence=%s", base, emptyDoctorField(outcome), strings.TrimSpace(rec.ID), compactDoctorDetail(rec.OracleResult, 220)), true, false
	}
	return "", false, false
}

func tartVerifyVMSmokeHasRecentHealthy(base string, now time.Time) bool {
	rec, ok := latestHealthyTartVerifyVMSmokeObservation(base)
	if !ok {
		return false
	}
	age := now.Sub(time.Unix(rec.Unix, 0))
	return rec.Unix > 0 && age >= 0 && age <= tartVerifyVMSmokeMaxAge
}

func tartVerifyVMSmokeBlocker(base string, now time.Time) string {
	issue, _, _ := tartVerifyVMSmokeIssue(base, now)
	return issue
}

func tartVerifyVMSmokeResourceContention(rec learning.FeedbackRecord) bool {
	if learning.AdmissionContentionSubtype(rec.FailureSubtype) {
		return true
	}
	if strings.ToLower(strings.TrimSpace(rec.FailureSubtype)) != "tart-vm" {
		return false
	}
	// Legacy rows written before verify-vm typed contention as tart-run-slot carry it only in prose.
	text := strings.ToLower(strings.Join([]string{rec.OracleResult, rec.MemoryWrite}, "\n"))
	return strings.Contains(text, "run-slot contention") ||
		strings.Contains(text, "tart fleet full") ||
		strings.Contains(text, "number of vms exceeds the system limit")
}

func tartVerifyVMSmokeGuestReadinessTransient(rec learning.FeedbackRecord) bool {
	text := strings.ToLower(strings.Join([]string{rec.OracleResult, rec.MemoryWrite}, "\n"))
	return strings.Contains(text, "guest environment proof incomplete")
}

func latestTartVerifyVMSmokeObservation(base string) (learning.FeedbackRecord, bool) {
	return latestTartVerifyVMSmokeObservationMatching(base, nil)
}

func latestHealthyTartVerifyVMSmokeObservation(base string) (learning.FeedbackRecord, bool) {
	return latestTartVerifyVMSmokeObservationMatching(base, func(rec learning.FeedbackRecord) bool {
		return strings.EqualFold(strings.TrimSpace(rec.Outcome), "completed_no_crash")
	})
}

func latestTartVerifyVMSmokeObservationMatching(base string, match func(learning.FeedbackRecord) bool) (learning.FeedbackRecord, bool) {
	lead := "verify-vm:" + strings.TrimSpace(base)
	var latest learning.FeedbackRecord
	ok := false
	// Scan all feedback records, not just the tail. Smoke observations are
	// sparse (one per protected base every few hours) but the autonomous loop
	// can write thousands of unrelated records per hour; a small tail window
	// falsely reports "no observation" when the latest smoke is slightly older
	// than the window. The file is append-only JSONL, so scanning the full set
	// is bounded by file size, not by record count, and doctor runs are infrequent.
	for _, rec := range learning.FeedbackRecords(0) {
		if strings.ToLower(strings.TrimSpace(rec.Kind)) != "observation" {
			continue
		}
		if strings.TrimSpace(rec.Lead) != lead {
			continue
		}
		if strings.ToLower(strings.TrimSpace(rec.ActionType)) != "verify" {
			continue
		}
		// A reconciler-synthesized row is an absence-of-data marker (the LLM never
		// wrote an observation before the pairing-debt grace window), NOT a real
		// smoke outcome. ReconcileStaleFeedbackActions already excludes its own
		// rows from resolution debt for the same reason; the doctor must not latch
		// onto its "invalid" outcome as the latest smoke, or a transient-infra boot
		// timeout that was never re-observed poisons the Tart-health gate forever.
		if learning.IsStaleActionReconcilerRecord(rec) {
			continue
		}
		if !isTartVerifyVMSmokeObservation(rec) {
			continue
		}
		if match != nil && !match(rec) {
			continue
		}
		if !ok || rec.Unix >= latest.Unix {
			latest = rec
			ok = true
		}
	}
	return latest, ok
}

func isTartVerifyVMSmokeObservation(rec learning.FeedbackRecord) bool {
	target := strings.TrimSpace(rec.Target)
	if rec.Smoke {
		// A smoke row is Tart health evidence only when it ran the built-in
		// smoke command (every historical version emits the completion
		// marker). Legacy rows that carried smoke=true on a custom target
		// probe must not drive Tart VM health.
		return target == "" || strings.Contains(target, "verify-vm smoke completed")
	}
	if target == verifyVMSmokeRunCommand {
		return true
	}
	text := strings.ToLower(strings.Join([]string{rec.Target, rec.OracleResult, rec.MemoryWrite}, "\n"))
	return strings.Contains(text, "verify-vm smoke completed")
}

// registeredProtectedCVEVictimBase reports whether name is carried in tart.protected_bases
// AND described in tart.bases with complete role=cve-victim metadata (status, macOS version,
// build, and an explicit SIP state). This is the single definition of "the typed inventory
// deliberately owns this historical victim base"; both the protected-base audit and the
// host-exact staleness rule key off it so a registered victim cannot be healthy for one and
// stale drift for the other.
func registeredProtectedCVEVictimBase(baseByName map[string]labresources.Base, protected map[string]bool, name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || !protected[name] {
		return false
	}
	meta, ok := baseByName[name]
	if !ok {
		return false
	}
	sip := strings.ToLower(strings.TrimSpace(meta.SIP))
	return strings.EqualFold(strings.TrimSpace(meta.Role), "cve-victim") &&
		strings.EqualFold(strings.TrimSpace(meta.Status), "protected") &&
		strings.TrimSpace(meta.MacOSVersion) != "" &&
		strings.TrimSpace(meta.Build) != "" &&
		(sip == "on" || sip == "off")
}

func isManagedMacOSSIPBaseName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(low, "macos-") && (strings.Contains(low, "-sipon") || strings.Contains(low, "-sipoff"))
}

func hostExactManagedMacOSSIPBaseName(name string, host doctorHostOS) bool {
	version := strings.TrimSpace(host.Version)
	build := strings.ToLower(strings.TrimSpace(host.Build))
	if version == "" || build == "" {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(name))
	on := fmt.Sprintf("macos-%s-%s-sipon", strings.ToLower(version), build)
	off := fmt.Sprintf("macos-%s-%s-sipoff", strings.ToLower(version), build)
	return strings.HasPrefix(low, on) || strings.HasPrefix(low, off)
}

func tartRefreshBlockerContext(host doctorHostOS) string {
	return tartRefreshBlockerContextFromFile(tartRefreshBlockerPath, host)
}

func tartRefreshBlockerContextFromFile(path string, host doctorHostOS) string {
	blocker, ok := tartRefreshBlockerFromFile(path, host)
	if !ok {
		return ""
	}
	return tartRefreshBlockerContextString(blocker)
}

func tartRefreshBlockerForHost(host doctorHostOS) (tartRefreshBlocker, bool) {
	return tartRefreshBlockerFromFile(tartRefreshBlockerPath, host)
}

func tartRefreshBlockerFromFile(path string, host doctorHostOS) (tartRefreshBlocker, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return tartRefreshBlocker{}, false
	}
	var blocker tartRefreshBlocker
	if err := json.Unmarshal(b, &blocker); err != nil {
		return tartRefreshBlocker{}, false
	}
	class := strings.TrimSpace(blocker.Class)
	if class == "" {
		return tartRefreshBlocker{}, false
	}
	if host.Version != "" && strings.TrimSpace(blocker.HostVersion) != "" && strings.TrimSpace(blocker.HostVersion) != host.Version {
		return tartRefreshBlocker{}, false
	}
	if host.Build != "" && strings.TrimSpace(blocker.HostBuild) != "" && strings.TrimSpace(blocker.HostBuild) != host.Build {
		return tartRefreshBlocker{}, false
	}
	return blocker, true
}

func tartRefreshBlockerContextString(blocker tartRefreshBlocker) string {
	class := strings.TrimSpace(blocker.Class)
	out := "routed blocker=" + class
	if reason := compactDoctorDetail(blocker.Reason, 220); reason != "" {
		out += ": " + reason
	}
	if next := compactDoctorDetail(blocker.NextAction, 220); next != "" {
		out += "; next=" + next
	}
	return out
}

func tartRefreshBlockerNonHardForDoctor(blocker tartRefreshBlocker, ok bool) bool {
	return ok && strings.TrimSpace(blocker.Class) == tartHostExactGuestAgentSourceVerifyFailed
}

func compactDoctorDetail(s string, max int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if s == "" || len(s) <= max {
		return s
	}
	if max <= 1 {
		return s[:max]
	}
	return s[:max-1] + "..."
}

func emptyDoctorField(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return strings.TrimSpace(s)
}
