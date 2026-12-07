package config

// VerificationConfig configures PoC verification on a local, SSH, or Tart target.
// It is the live configuration contract used by cmd/appleworm-verify, cmd/appleworm-fuzz,
// and the pocrunner/fuzzrunner seams.
type VerificationConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Provider   string `yaml:"provider"` // local|ssh|tart; empty preserves local/SSH behaviour
	TargetHost string `yaml:"target_host"`
	TargetUser string `yaml:"target_user"`
	ScratchDir string `yaml:"scratch_dir"`
	CrashDir   string `yaml:"crash_dir"`
	SSHKeyPath string `yaml:"ssh_key_path"`
	ConnectSec int    `yaml:"connect_timeout"`

	// Tart fields are used when Provider=tart. The runner delegates to
	// appleworm-mem verify-vm so Tart lifecycle, locks, cleanup, smoke, and feedback
	// stay centralized.
	TartSIP        string `yaml:"tart_sip"` // on|off; empty defaults to on
	TartBase       string `yaml:"tart_base"`
	TartProfile    string `yaml:"tart_profile"`
	TartMemBin     string `yaml:"tart_mem_bin"`
	TartBootSec    int    `yaml:"tart_boot_seconds"`
	TartTimeoutSec int    `yaml:"tart_timeout_seconds"`
	TartKeep       bool   `yaml:"tart_keep"`

	// HuntLogPath overrides the default data/hunt_events.jsonl for this runner.
	HuntLogPath string `yaml:"hunt_log_path"`

	// SIPCheckOverride is test-only. When non-nil it forces the SIP gate result
	// without executing csrutil, so unit tests can run on any host.
	SIPCheckOverride *bool `yaml:"-"`

	// LoadCeilingOverride is test-only. When non-nil it overrides the production
	// verify_load_ceiling tuning threshold so unit tests are not flaked by the
	// host load average during parallel package runs.
	LoadCeilingOverride *float64 `yaml:"-"`
}
