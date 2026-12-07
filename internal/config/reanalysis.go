package config

// ReAnalysisConfig configures the static-analysis / reverse-engineering runner seam.
// It is consumed by cmd/appleworm-re and by the reanalysisrunner providers.
type ReAnalysisConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Provider   string `yaml:"provider"`    // local|ghidra|hopper|ida; empty defaults to local
	CacheDir   string `yaml:"cache_dir"`   // defaults to .cache/appleworm-re
	IPSWBin    string `yaml:"ipsw_bin"`    // defaults to "ipsw" on PATH or $APPLEWORM_IPSW_BIN
	OToolBin   string `yaml:"otool_bin"`   // defaults to "otool"
	StringsBin string `yaml:"strings_bin"` // defaults to "strings"
	NMBin      string `yaml:"nm_bin"`      // defaults to "nm"
	TimeoutSec int    `yaml:"timeout_sec"` // default 60

	// Ghidra-specific settings.
	GhidraHome        string `yaml:"ghidra_home"`         // directory containing support/analyzeHeadless
	GhidraHeadlessBin string `yaml:"ghidra_headless_bin"` // explicit path override
	GhidraScriptPath  string `yaml:"ghidra_script_path"`  // defaults to scripts/ghidra
	GhidraScriptName  string `yaml:"ghidra_script_name"`  // defaults to ExportFunction.py
	GhidraProjectDir  string `yaml:"ghidra_project_dir"`  // temp project parent; defaults to appleworm-re-ghidra-projects
	GhidraTimeoutSec  int    `yaml:"ghidra_timeout_sec"`  // default 600
	GhidraMaxMem      string `yaml:"ghidra_max_mem"`      // max heap for headless Ghidra; default 8G
	GhidraPyGhidraBin string `yaml:"ghidra_pyghidra_bin"` // python with pyghidra installed; auto-detected if empty
}
