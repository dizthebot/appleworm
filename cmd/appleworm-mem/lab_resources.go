package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

const defaultLabResourcesConfig = "config/lab-resources.yaml"

func cmdLabResources(args []string) {
	fs := flag.NewFlagSet("lab-resources", flag.ExitOnError)
	configPath := fs.String("config", "", "lab resources YAML path; overrides APPLEWORM_LAB_RESOURCES_CONFIG")
	jsonOut := fs.Bool("json", false, "print the complete lab resource inventory as JSON")
	sipOffBase := fs.Bool("sip-off-base", false, "print the SIP-off Tart verify base")
	sipOffFallbackBase := fs.Bool("sip-off-fallback-base", false, "print the SIP-off fallback Tart verify base")
	sipOnBase := fs.Bool("sip-on-base", false, "print the SIP-on Tart verify base")
	clonePrefix := fs.Bool("clone-prefix", false, "print the verify-vm clone prefix")
	protected := fs.Bool("protected-tart-bases", false, "print protected Tart base names, space-separated")
	protectedCVEVictims := fs.Bool("protected-cve-victim-tart-bases", false, "print protected role=cve-victim Tart base names, space-separated")
	verificationTarget := fs.Bool("verification-target", false, "print the pinned SIP-base macOS target as '<version> <build>'; empty line when unpinned (callers fall back to the live host)")
	hostExactExemptionActive := fs.Bool("host-exact-exemption-active", false, "exit 0 if the live host matches a configured host-exact exemption, else exit 1")
	tartMaxConcurrent := fs.Bool("tart-max-concurrent", false, "print the effective concurrent Tart VM cap (env override > tart.max_concurrent > default)")
	prompt := fs.Bool("prompt", false, "print compact prompt summary")
	refreshTartBases := fs.Bool("refresh-tart-bases", false, "update config/lab-resources.yaml to select verified refreshed Tart SIP bases")
	registerProtectedTartBase := fs.Bool("register-protected-tart-base", false, "add independently verified CVE-victim metadata without changing the selected SIP pair")
	refreshVersion := fs.String("macos-version", "", "macOS version for Tart base refresh or registration")
	refreshBuild := fs.String("build", "", "macOS build for Tart base refresh or registration")
	refreshSIPOff := fs.String("refresh-sip-off-base", "", "verified SIP-off base for -refresh-tart-bases")
	refreshSIPOffFallback := fs.String("refresh-sip-off-fallback-base", "", "verified SIP-off fallback base for -refresh-tart-bases")
	refreshSIPOn := fs.String("refresh-sip-on-base", "", "verified SIP-on base for -refresh-tart-bases")
	registerName := fs.String("base-name", "", "Tart base name for -register-protected-tart-base")
	registerSIP := fs.String("sip", "", "SIP state on|off for -register-protected-tart-base")
	registerRole := fs.String("role", "cve-victim", "role for -register-protected-tart-base; must be cve-victim")
	registerNotes := fs.String("notes", "", "evidence note for -register-protected-tart-base")
	unregisterProtectedTartBase := fs.Bool("unregister-protected-tart-base", false, "remove one registered role=cve-victim base (named by -base-name) from lab resources so the host-reaper census can tart-delete it")
	baseDemand := fs.Bool("base-demand", false, "print deduplicated demand for absent lab guests, aggregated from typed failure_subtype=lab-base-absent rows")
	hardwareDemand := fs.Bool("demand", false, "print deduplicated typed demand for absent hardware/device capabilities")
	demandLimit := fs.Int("limit", 0, "bound how many feedback rows -demand scans; 0 scans all. -base-demand always scans the full ledger (deletion gates rely on it)")
	_ = fs.Parse(args)

	// -json is an OUTPUT FORMAT for -base-demand, not a competing mode. Counting
	// it as a mode would reject the documented `-base-demand -json` invocation.
	jsonIsMode := *jsonOut && !*baseDemand && !*hardwareDemand
	modes := labResourceModeCount(jsonIsMode, *sipOffBase, *sipOffFallbackBase, *sipOnBase, *clonePrefix, *protected, *protectedCVEVictims, *verificationTarget, *hostExactExemptionActive, *tartMaxConcurrent, *prompt, *refreshTartBases, *registerProtectedTartBase, *unregisterProtectedTartBase, *baseDemand, *hardwareDemand)
	if modes != 1 {
		fmt.Fprintln(os.Stderr, "lab-resources: choose exactly one output flag; no default output mode")
		fs.Usage()
		os.Exit(2)
	}
	if *refreshTartBases {
		path := *configPath
		if strings.TrimSpace(path) == "" {
			path = defaultLabResourcesConfig
		}
		written, err := labresources.RefreshTartBasesFile(path, labresources.TartBaseRefresh{
			MacOSVersion:       *refreshVersion,
			Build:              *refreshBuild,
			SIPOffBase:         *refreshSIPOff,
			SIPOffFallbackBase: *refreshSIPOffFallback,
			SIPOnBase:          *refreshSIPOn,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources refresh-tart-bases:", err)
			os.Exit(1)
		}
		fmt.Println(written)
		return
	}
	if *registerProtectedTartBase {
		path := *configPath
		if strings.TrimSpace(path) == "" {
			path = defaultLabResourcesConfig
		}
		written, err := runRegisterProtectedTartBase(path, labresources.ProtectedTartBaseRegistration{
			Name:         *registerName,
			MacOSVersion: *refreshVersion,
			Build:        *refreshBuild,
			SIP:          *registerSIP,
			Role:         *registerRole,
			Notes:        *registerNotes,
		}, tartBaseIdentityProbeSecs, time.Now())
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources register-protected-tart-base:", err)
			os.Exit(1)
		}
		fmt.Println(written)
		return
	}

	if *unregisterProtectedTartBase {
		path := *configPath
		if strings.TrimSpace(path) == "" {
			path = defaultLabResourcesConfig
		}
		written, err := labresources.UnregisterProtectedTartBaseFile(path, *registerName)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources unregister-protected-tart-base:", err)
			os.Exit(1)
		}
		fmt.Println(written)
		return
	}

	if *tartMaxConcurrent {
		fmt.Println(labresources.EffectiveTartMaxConcurrent(labResourcesConfigPath(*configPath)))
		return
	}

	if *baseDemand {
		// Full scan regardless of -limit: the host reaper and tart-base-refresh gate guest DELETION on this
		// oracle, so a bounded window would hide older-but-open demand from exactly those callers.
		printLabBaseDemand(learning.LabBaseDemandQueue(0), *jsonOut)
		return
	}
	if *hardwareDemand {
		res, err := loadLabResources(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources demand:", err)
			os.Exit(1)
		}
		printLabHardwareDemand(learning.LabHardwareDemandQueueWithInventory(*demandLimit, res, true), *jsonOut)
		return
	}

	res, err := loadLabResources(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab-resources:", err)
		os.Exit(1)
	}

	switch {
	case *jsonOut:
		fmt.Println(res.JSON())
	case *sipOffBase:
		fmt.Println(res.SIPOffBase())
	case *sipOffFallbackBase:
		fmt.Println(res.SIPOffFallbackBase())
	case *sipOnBase:
		fmt.Println(res.SIPOnBase())
	case *clonePrefix:
		fmt.Println(strings.TrimSpace(res.Tart.ClonePrefix))
	case *protected:
		fmt.Println(strings.Join(res.ProtectedTartBases(), " "))
	case *protectedCVEVictims:
		fmt.Println(strings.Join(res.ProtectedCVEVictimTartBases(), " "))
	case *verificationTarget:
		// "<version> <build>", or an empty line when unpinned so shell callers can fall
		// back to the live host without parsing a sentinel word.
		version, build := res.VerificationTarget()
		if version == "" || build == "" {
			fmt.Println()
			break
		}
		fmt.Println(version + " " + build)
	case *hostExactExemptionActive:
		host := readDoctorHostOS()
		if res.HostExactExemptionActive(host.Version, host.Build) {
			os.Exit(0)
		}
		os.Exit(1)
	case *prompt:
		fmt.Println(res.PromptSummary())
	}
}

func labResourceModeCount(modes ...bool) int {
	n := 0
	for _, enabled := range modes {
		if enabled {
			n++
		}
	}
	return n
}

// labResourcesConfigPath resolves the lab resources path: explicit flag > env > default.
func labResourcesConfigPath(configPath string) string {
	if p := strings.TrimSpace(configPath); p != "" {
		return p
	}
	if envPath := strings.TrimSpace(os.Getenv(labresources.EnvConfigPath)); envPath != "" {
		return envPath
	}
	return defaultLabResourcesConfig
}

func loadLabResources(configPath string) (labresources.Resources, error) {
	return labresources.Load(labResourcesConfigPath(configPath))
}

// --- oracle-gated protected Tart base registration ---
//
// A typed lab base is a PROMISE that `verify-vm -base <name>` can drive that guest at the
// named build and SIP state. Nothing enforced that promise: registration was a pure YAML
// edit, so an operator-asserted build, an unreachable guest, and a guest with no Tart guest
// agent all produced an identical, confident-looking inventory row.
//
// That is not a cosmetic defect. A large block of escalations parks on
// "exact <build> role=cve-victim absent from LAB INVENTORY", and clearing that blocker emits
// a structured resource delta that re-admits every parked lead. If the row that cleared it
// names a guest that cannot actually be driven, each re-admitted lead re-derives the same
// block one layer deeper -- the tautological gate already documented for the lab-base-absent
// prerequisite class in yield_next.go. Measured on the runtime host at head c941f9de: the two
// retained guests those escalations name (appleworm-vm-25f71-yarr, appleworm-vm-25e253-jsc-b4c9) boot
// and take a DHCP lease but answer neither `tart exec` (no guest agent) nor ssh:22, so
// registering them on asserted metadata would have minted exactly that phantom base.
//
// The gate is therefore an external oracle, not extra validation: the guest must state its
// own version, build, and SIP state, and that statement must match what is being written. A
// guest that cannot answer is not registrable at any confidence level.
const tartBaseIdentityProbeSecs = 30

type tartGuestIdentity struct {
	Version string
	Build   string
	SIP     string
	Raw     string
}

// probeTartGuestIdentity asks the guest what it is. Markers are printed by the guest so
// login-shell noise cannot be mistaken for an answer.
func probeTartGuestIdentity(name string, secs int) (tartGuestIdentity, error) {
	id := tartGuestIdentity{}
	if strings.TrimSpace(name) == "" {
		return id, errors.New("Tart base name is required for the guest identity probe")
	}
	out, err := guestExec(name, secs,
		`printf 'APPLEWORM_PV=%s\n' "$(sw_vers -productVersion 2>&1)"; `+
			`printf 'APPLEWORM_BV=%s\n' "$(sw_vers -buildVersion 2>&1)"; `+
			`printf 'APPLEWORM_SIP=%s\n' "$(csrutil status 2>&1)"`)
	id.Raw = strings.TrimSpace(out)
	if err != nil {
		return id, fmt.Errorf("guest %q did not answer the identity probe: %v; output: %s",
			name, err, clipVerifyVMEvidence(id.Raw))
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "APPLEWORM_PV="):
			id.Version = strings.TrimSpace(strings.TrimPrefix(line, "APPLEWORM_PV="))
		case strings.HasPrefix(line, "APPLEWORM_BV="):
			id.Build = strings.TrimSpace(strings.TrimPrefix(line, "APPLEWORM_BV="))
		case strings.HasPrefix(line, "APPLEWORM_SIP="):
			id.SIP = csrutilSIPState(strings.TrimPrefix(line, "APPLEWORM_SIP="))
		}
	}
	if id.Version == "" || id.Build == "" || id.SIP == "" {
		return id, fmt.Errorf("guest %q answered but did not report a complete identity (version=%q build=%q sip=%q); output: %s",
			name, id.Version, id.Build, id.SIP, clipVerifyVMEvidence(id.Raw))
	}
	return id, nil
}

// csrutilSIPState reads the status WORD, not the whole line. `csrutil status` under a custom
// configuration prints "status: unknown (Custom Configuration)." and then per-flag lines that
// each contain "enabled"/"disabled"; a substring match would silently pick one of those up and
// mint a base whose SIP state is a guess. An unrecognised word yields "" so the caller refuses.
func csrutilSIPState(line string) string {
	status := strings.ToLower(strings.TrimSpace(line))
	if i := strings.Index(status, "status:"); i >= 0 {
		status = status[i+len("status:"):]
	}
	if j := strings.IndexByte(status, '.'); j >= 0 {
		status = status[:j]
	}
	switch strings.TrimSpace(status) {
	case "enabled":
		return "on"
	case "disabled":
		return "off"
	default:
		return ""
	}
}

// verifiedTartBaseRegistrationNotes returns the notes to persist, with the oracle's answer as
// provenance, or refuses. It never writes.
func verifiedTartBaseRegistrationNotes(reg labresources.ProtectedTartBaseRegistration, secs int, now time.Time) (string, error) {
	id, err := probeTartGuestIdentity(reg.Name, secs)
	if err != nil {
		return "", fmt.Errorf("%w; a guest that cannot answer `tart exec` can never back a typed base "+
			"(verify-vm drives every base through the guest agent): boot it with `tart run --no-graphics %s`, "+
			"install the Tart guest agent, and retry -- or delete the guest", err, reg.Name)
	}
	var mismatches []string
	if !strings.EqualFold(strings.TrimSpace(id.Version), strings.TrimSpace(reg.MacOSVersion)) {
		mismatches = append(mismatches, fmt.Sprintf("macos-version flag=%q guest=%q", reg.MacOSVersion, id.Version))
	}
	if !strings.EqualFold(strings.TrimSpace(id.Build), strings.TrimSpace(reg.Build)) {
		mismatches = append(mismatches, fmt.Sprintf("build flag=%q guest=%q", reg.Build, id.Build))
	}
	if !strings.EqualFold(id.SIP, strings.TrimSpace(reg.SIP)) {
		mismatches = append(mismatches, fmt.Sprintf("sip flag=%q guest=%q", reg.SIP, id.SIP))
	}
	if len(mismatches) > 0 {
		return "", fmt.Errorf("guest %q contradicts the requested registration: %s; "+
			"register what the guest actually is, or rebuild the guest at the requested build",
			reg.Name, strings.Join(mismatches, "; "))
	}
	provenance := fmt.Sprintf("oracle: `tart exec %s` reported macOS %s/%s SIP=%s at %s",
		reg.Name, id.Version, id.Build, id.SIP, now.UTC().Format(time.RFC3339))
	if notes := strings.TrimSpace(reg.Notes); notes != "" {
		return notes + " | " + provenance, nil
	}
	return provenance, nil
}

// runRegisterProtectedTartBase gates the write on the oracle. On refusal the YAML is left
// byte-identical, so a failed registration can never half-mint a base.
func runRegisterProtectedTartBase(path string, reg labresources.ProtectedTartBaseRegistration, secs int, now time.Time) (string, error) {
	notes, err := verifiedTartBaseRegistrationNotes(reg, secs, now)
	if err != nil {
		return "", err
	}
	reg.Notes = notes
	return labresources.RegisterProtectedTartBaseFile(path, reg)
}

// printLabBaseDemand renders the absent-lab-guest producer queue.
//
// The untyped group is printed rather than dropped: it is the measurable
// remainder of rows that named no exact build, and it is the number that must
// fall as writers adopt -required-build.
func printLabBaseDemand(demand []learning.LabBaseDemand, asJSON bool) {
	if asJSON {
		b, err := json.MarshalIndent(demand, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources base-demand:", err)
			os.Exit(1)
		}
		fmt.Println(string(b))
		return
	}
	if len(demand) == 0 {
		fmt.Println("lab base demand: none")
		return
	}
	for _, d := range demand {
		label := d.Build
		if label == "" {
			label = d.Base
		}
		if label == "" {
			label = "UNTYPED"
		}
		sip := d.SIP
		if sip == "" {
			sip = "any"
		}
		fmt.Printf("%s sip=%s leads=%d rows=%d typed=%t\n", label, sip, d.LeadCount, d.Rows, d.Typed)
	}
}

func printLabHardwareDemand(demand []learning.LabHardwareDemand, asJSON bool) {
	if asJSON {
		b, err := json.MarshalIndent(demand, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "lab-resources demand:", err)
			os.Exit(1)
		}
		fmt.Println(string(b))
		return
	}
	if len(demand) == 0 {
		fmt.Println("lab hardware demand: none")
		return
	}
	for _, d := range demand {
		label := d.Capability
		if label == "" {
			label = "UNTYPED"
		}
		fmt.Printf("%s subtype=%s leads=%d hits=%d priority=%d typed=%t\n", label, d.FailureSubtype, d.LeadCount, d.Hits, d.MaxPriority, d.Typed)
	}
}
