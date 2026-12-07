package reanalysisrunner

import (
	"context"
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
)

// NewRunner selects the configured analysis provider.
func NewRunner(cfg config.ReAnalysisConfig) Runner {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch provider {
	case "", "local":
		return NewLocalRunner(cfg)
	case "ghidra":
		return NewGhidraRunner(cfg)
	default:
		return unsupportedProviderRunner{provider: provider}
	}
}

type unsupportedProviderRunner struct {
	provider string
}

func (r unsupportedProviderRunner) Analyze(context.Context, AnalysisRequest) (AnalysisResult, error) {
	return AnalysisResult{
		Provider:    r.provider,
		Limitations: []string{fmt.Sprintf("unsupported provider %q", r.provider)},
	}, fmt.Errorf("unsupported reanalysis provider %q", r.provider)
}
