package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/hazcod/appleworm/internal/labresources"
)

type tartBaseRefreshOptions struct {
	Root        string
	ConfigPath  string
	Home        string
	DestRoot    string
	HostVersion string
	HostBuild   string
	Executor    string
	Force       bool
	StrictIPSW  bool
	TartGet     func(string) bool
}

type tartBaseRefreshPlan struct {
	Root                            string            `json:"root"`
	ConfigPath                      string            `json:"config_path"`
	HostVersion                     string            `json:"host_version"`
	HostBuild                       string            `json:"host_build"`
	TargetSIPOnBase                 string            `json:"target_sip_on_base"`
	TargetSIPOffBase                string            `json:"target_sip_off_base"`
	ConfiguredSIPOnBase             string            `json:"configured_sip_on_base"`
	ConfiguredSIPOffBase            string            `json:"configured_sip_off_base"`
	ExactIPSWPath                   string            `json:"exact_ipsw_path,omitempty"`
	ExactIPSWPresent                bool              `json:"exact_ipsw_present"`
	IPSWOptional                    bool              `json:"ipsw_optional"`
	IPSWOptionalReason              string            `json:"ipsw_optional_reason,omitempty"`
	SoftwareUpdateFallbackBase      string            `json:"softwareupdate_fallback_base,omitempty"`
	SoftwareUpdateFallbackAvailable bool              `json:"softwareupdate_fallback_available"`
	Executor                        string            `json:"executor"`
	ExecutorArgs                    []string          `json:"executor_args"`
	ExecutorEnv                     map[string]string `json:"executor_env,omitempty"`
}

func cmdTartBaseRefresh(args []string) {
	fs := flag.NewFlagSet("tart-base-refresh", flag.ExitOnError)
	force := fs.Bool("force", false, "bypass the executor cooldown")
	dryRun := fs.Bool("dry-run", false, "print the dynamic refresh plan and do not run the executor")
	jsonOut := fs.Bool("json", false, "print the dynamic refresh plan as JSON")
	strictIPSW := fs.Bool("strict-ipsw", false, "require an exact restore IPSW instead of allowing registry/softwareupdate rungs")
	executor := fs.String("executor", "", "refresh executor path; default scripts/tart-base-refresh.sh")
	config := fs.String("config", "", "lab resources YAML path")
	ifBaseAbsent := fs.Bool("if-base-absent", false, "retry-trigger mode: exit 0 without work when the host-exact SIP-on base already exists")
	_ = fs.Parse(args)

	root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT"))
	if root == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(os.Stderr, "tart-base-refresh: cwd:", err)
			os.Exit(1)
		}
		root = wd
	}
	version := strings.TrimSpace(os.Getenv("APPLEWORM_TART_BASE_REFRESH_HOST_VERSION"))
	build := strings.TrimSpace(os.Getenv("APPLEWORM_TART_BASE_REFRESH_HOST_BUILD"))
	var err error
	if version == "" {
		version, err = commandOutputTrim("sw_vers", "-productVersion")
		if err != nil {
			fmt.Fprintln(os.Stderr, "tart-base-refresh: sw_vers -productVersion:", err)
			os.Exit(1)
		}
	}
	if build == "" {
		build, err = commandOutputTrim("sw_vers", "-buildVersion")
		if err != nil {
			fmt.Fprintln(os.Stderr, "tart-base-refresh: sw_vers -buildVersion:", err)
			os.Exit(1)
		}
	}
	home, _ := os.UserHomeDir()
	opts := tartBaseRefreshOptions{
		Root:        root,
		ConfigPath:  *config,
		Home:        home,
		DestRoot:    strings.TrimSpace(os.Getenv("APPLEWORM_MACOS_IPSW_ROOT")),
		HostVersion: version,
		HostBuild:   build,
		Executor:    *executor,
		Force:       *force,
		StrictIPSW:  *strictIPSW,
		TartGet:     tartGetExists,
	}
	plan, err := buildTartBaseRefreshPlan(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tart-base-refresh:", err)
		os.Exit(1)
	}
	if *dryRun || *jsonOut {
		printTartBaseRefreshPlan(plan)
		if *dryRun {
			return
		}
	}
	if *ifBaseAbsent && tartGetExists(plan.TargetSIPOnBase) {
		fmt.Fprintf(os.Stderr, "tart-base-refresh: base %s present; retry trigger no-op\n", plan.TargetSIPOnBase)
		return
	}
	if err := tartBaseRefreshGUIPreflight(verifyVMGUISessionBlocker); err != nil {
		fmt.Fprintln(os.Stderr, "tart-base-refresh:", err)
		os.Exit(tartBaseRefreshGUISessionExit)
	}
	if err := runTartBaseRefreshPlan(plan); err != nil {
		fmt.Fprintln(os.Stderr, "tart-base-refresh:", err)
		os.Exit(1)
	}
}

// tartBaseRefreshGUISessionExit is EX_TEMPFAIL: a retry trigger may try again
// once the host Aqua session is back; it is not a packer failure.
const tartBaseRefreshGUISessionExit = 75

// tartBaseRefreshGUIPreflight refuses to start `tart create`/packer while the
// host has no Aqua session (VZ cannot mint a host key). The error is typed
// `gui-session` so logs never present it as sipon-ipsw-packer-failed.
func tartBaseRefreshGUIPreflight(blocker func() (string, bool)) error {
	if evidence, absent := blocker(); absent {
		return fmt.Errorf("failure_subtype=gui-session: %s", evidence)
	}
	return nil
}

func buildTartBaseRefreshPlan(opts tartBaseRefreshOptions) (tartBaseRefreshPlan, error) {
	opts.Root = strings.TrimSpace(opts.Root)
	if opts.Root == "" {
		opts.Root = "."
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return tartBaseRefreshPlan{}, err
	}
	opts.Root = root
	if opts.ConfigPath == "" {
		opts.ConfigPath = strings.TrimSpace(os.Getenv(labResourcesConfigEnvName()))
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = defaultLabResourcesConfig
	}
	res, err := loadLabResources(opts.ConfigPath)
	if err != nil {
		return tartBaseRefreshPlan{}, err
	}
	version := strings.TrimSpace(opts.HostVersion)
	build := strings.TrimSpace(opts.HostBuild)
	if version == "" || build == "" {
		return tartBaseRefreshPlan{}, fmt.Errorf("host macOS version/build required, got %q/%q", version, build)
	}
	buildLower := strings.ToLower(build)
	if opts.Home == "" {
		opts.Home, _ = os.UserHomeDir()
	}
	if opts.DestRoot == "" {
		opts.DestRoot = filepath.Join(opts.Home, "ipsw-macos")
	}
	ipsw := findTartRefreshIPSW(opts.DestRoot, opts.Home, version, build)
	executor := strings.TrimSpace(opts.Executor)
	if executor == "" {
		executor = filepath.Join(opts.Root, "scripts", "tart-base-refresh.sh")
	} else if !filepath.IsAbs(executor) {
		executor = filepath.Join(opts.Root, executor)
	}
	tartGet := opts.TartGet
	if tartGet == nil {
		tartGet = tartGetExists
	}
	oldOn := res.SIPOnBase()
	oldOff := res.SIPOffBase()
	targetOn := labresources.ManagedTartBaseName(version, buildLower, "on")
	targetOff := labresources.ManagedTartBaseName(version, buildLower, "off")
	fallbackAvailable := oldOn != "" && oldOn != targetOn && !staleManagedSoftwareUpdateFallback(oldOn, targetOn) && tartGet(oldOn)
	plan := tartBaseRefreshPlan{
		Root:                            opts.Root,
		ConfigPath:                      opts.ConfigPath,
		HostVersion:                     version,
		HostBuild:                       build,
		TargetSIPOnBase:                 targetOn,
		TargetSIPOffBase:                targetOff,
		ConfiguredSIPOnBase:             oldOn,
		ConfiguredSIPOffBase:            oldOff,
		ExactIPSWPath:                   ipsw,
		ExactIPSWPresent:                ipsw != "",
		SoftwareUpdateFallbackBase:      oldOn,
		SoftwareUpdateFallbackAvailable: fallbackAvailable,
		Executor:                        executor,
		ExecutorEnv:                     map[string]string{},
	}
	if opts.Force {
		plan.ExecutorArgs = append(plan.ExecutorArgs, "--force")
	}
	if !plan.ExactIPSWPresent && !opts.StrictIPSW {
		plan.IPSWOptional = true
		plan.IPSWOptionalReason = "exact restore IPSW is not staged; continue to available non-IPSW rungs before declaring a producer blocker"
		plan.ExecutorEnv["APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL"] = "1"
	}
	if len(plan.ExecutorEnv) == 0 {
		plan.ExecutorEnv = nil
	}
	return plan, nil
}

func staleManagedSoftwareUpdateFallback(base, targetOn string) bool {
	if !strings.HasPrefix(base, "macos-") {
		return false
	}
	if !strings.HasSuffix(base, "-sipon") && !strings.HasSuffix(base, "-sipoff") {
		return false
	}
	return base != targetOn
}

func runTartBaseRefreshPlan(plan tartBaseRefreshPlan) error {
	if strings.TrimSpace(plan.Executor) == "" {
		return fmt.Errorf("executor path is empty")
	}
	if plan.ExecutorEnv["APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL"] == "1" {
		if err := clearRestoreIPSWMissingBlocker(plan.Root, plan.HostVersion, plan.HostBuild); err != nil {
			return err
		}
	}
	args := append([]string{plan.Executor}, plan.ExecutorArgs...)
	cmd := exec.Command("/bin/bash", args...)
	cmd.Dir = plan.Root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	env := os.Environ()
	env = setEnv(env, "APPLEWORM_ROOT", plan.Root)
	env = setEnv(env, labResourcesConfigEnvName(), plan.ConfigPath)
	for k, v := range plan.ExecutorEnv {
		env = setEnv(env, k, v)
	}
	cmd.Env = env
	return cmd.Run()
}

func clearRestoreIPSWMissingBlocker(root, version, build string) error {
	path := filepath.Join(strings.TrimSpace(root), "work", "tart-base-refresh.blocker.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var blocker struct {
		Class       string `json:"class"`
		HostVersion string `json:"host_version"`
		HostBuild   string `json:"host_build"`
	}
	if err := json.Unmarshal(b, &blocker); err != nil {
		return nil
	}
	if blocker.Class != "host-exact-restore-ipsw-missing" {
		return nil
	}
	if blocker.HostVersion != strings.TrimSpace(version) || blocker.HostBuild != strings.TrimSpace(build) {
		return nil
	}
	return os.Remove(path)
}

func printTartBaseRefreshPlan(plan tartBaseRefreshPlan) {
	b, _ := json.MarshalIndent(plan, "", "  ")
	fmt.Println(string(b))
}

func findTartRefreshIPSW(destRoot, home, version, build string) string {
	filename := fmt.Sprintf("UniversalMac_%s_%s_Restore.ipsw", version, build)
	var dirs []string
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path != "" {
			dirs = append(dirs, path)
		}
	}
	add(destRoot)
	add(filepath.Join(destRoot, version))
	add(filepath.Join(destRoot, build))
	for _, pattern := range []string{filepath.Join(home, "ipsw*"), filepath.Join(home, "ipsw*", version), filepath.Join(home, "ipsw*", build)} {
		matches, _ := filepath.Glob(pattern)
		for _, match := range matches {
			add(match)
		}
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		candidate := filepath.Join(dir, filename)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func tartGetExists(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	return exec.Command("tart", "get", name).Run() == nil
}

func commandOutputTrim(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(out)), err
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, item := range env {
		if strings.HasPrefix(item, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func labResourcesConfigEnvName() string {
	return "APPLEWORM_LAB_RESOURCES_CONFIG"
}
