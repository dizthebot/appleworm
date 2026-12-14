package labresources

import (
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Single owner of the concurrent Tart VM cap. Every Go, JS and shell reader derives the value from
// EffectiveTartMaxConcurrent (exposed as `appleworm-mem lab-resources -tart-max-concurrent`); nobody
// re-types the default.
const (
	DefaultTartMaxConcurrent = 1
	// EnvTartMaxRunning and EnvVerifyVMMaxConcurrent are both operator overrides; the first wins.
	EnvTartMaxRunning        = "APPLEWORM_TART_MAX_RUNNING"
	EnvVerifyVMMaxConcurrent = "APPLEWORM_VERIFY_VM_MAX_CONCURRENT"
)

func parseTartCap(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// EffectiveTartMaxConcurrent resolves env override > tart.max_concurrent in the lab resources file at
// configPath > DefaultTartMaxConcurrent. Invalid values fall through to the next source. The config is
// read with a light parse (no host base resolution or validation) so the cap stays resolvable when the
// rest of the inventory is not.
func EffectiveTartMaxConcurrent(configPath string) int {
	for _, name := range []string{EnvTartMaxRunning, EnvVerifyVMMaxConcurrent} {
		if n, ok := parseTartCap(os.Getenv(name)); ok {
			return n
		}
	}
	if strings.TrimSpace(configPath) != "" {
		if data, err := os.ReadFile(configPath); err == nil {
			var doc struct {
				Tart struct {
					MaxConcurrent int `yaml:"max_concurrent"`
				} `yaml:"tart"`
			}
			if yaml.Unmarshal(data, &doc) == nil && doc.Tart.MaxConcurrent >= 1 {
				return doc.Tart.MaxConcurrent
			}
		}
	}
	return DefaultTartMaxConcurrent
}
