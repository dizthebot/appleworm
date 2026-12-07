package token

import (
	"context"
	"fmt"
	"strings"
)

// Optimizer handles automatic token optimization strategies
type Optimizer struct {
	tracker *TokenTracker
	config  *Config
}

// OptimizationStrategy represents a token optimization approach
type OptimizationStrategy struct {
	Name             string
	Description      string
	EstimatedSavings float64 // Percentage savings (0.0-1.0)
	Complexity       string  // "low", "medium", "high"
	AutoApplicable   bool    // Can be applied automatically
}

// EffortLevel represents Claude Code effort levels
type EffortLevel string

const (
	EffortLow    EffortLevel = "low"
	EffortMedium EffortLevel = "medium"
	EffortMax    EffortLevel = "max"
)

// OperationType represents different types of Claude operations
type OperationType string

const (
	OpAnalysis      OperationType = "analysis"
	OpGeneration    OperationType = "generation"
	OpDecompilation OperationType = "decompilation"
	OpExploitation  OperationType = "exploitation"
	OpValidation    OperationType = "validation"
	OpOptimization  OperationType = "optimization"
	OpCLI           OperationType = "cli"
)

// NewOptimizer creates a new token optimizer
func NewOptimizer(tracker *TokenTracker, config *Config) *Optimizer {
	return &Optimizer{
		tracker: tracker,
		config:  config,
	}
}

// GetOptimalEffortLevel returns the optimal Claude effort level for an operation
func (o *Optimizer) GetOptimalEffortLevel(operation OperationType, workflowType string, context map[string]interface{}) EffortLevel {
	// High-complexity operations that benefit from max effort
	maxEffortOps := map[OperationType]bool{
		OpDecompilation: true,
		OpExploitation:  true,
	}

	// Medium-complexity operations
	mediumEffortOps := map[OperationType]bool{
		OpAnalysis:   true,
		OpValidation: true,
	}

	// Consider workflow-specific requirements
	if strings.Contains(strings.ToLower(workflowType), "ghidra") {
		// Ghidra analysis benefits from max effort for decompilation
		if operation == OpDecompilation || operation == OpAnalysis {
			return EffortMax
		}
	}

	if strings.Contains(strings.ToLower(workflowType), "hardware") {
		// Hardware exploitation requires max effort
		if operation == OpExploitation || operation == OpDecompilation {
			return EffortMax
		}
	}

	// Check context for complexity indicators
	if context != nil {
		if complexity, exists := context["complexity"]; exists {
			switch complexity {
			case "high", "critical":
				return EffortMax
			case "medium":
				return EffortMedium
			case "low", "simple":
				return EffortLow
			}
		}

		// Binary size indicator for Ghidra work
		if binarySize, exists := context["binary_size"]; exists {
			if size, ok := binarySize.(int64); ok {
				if size > 10*1024*1024 { // >10MB
					return EffortMax
				} else if size > 1024*1024 { // >1MB
					return EffortMedium
				}
			}
		}

		// Bounty potential indicator
		if bounty, exists := context["estimated_bounty"]; exists {
			if bountyValue, ok := bounty.(float64); ok {
				if bountyValue > 100000 { // >$100K
					return EffortMax
				} else if bountyValue > 25000 { // >$25K
					return EffortMedium
				}
			}
		}
	}

	// Default mapping based on operation type
	if maxEffortOps[operation] {
		return EffortMax
	} else if mediumEffortOps[operation] {
		return EffortMedium
	}

	return EffortLow
}

// BuildClaudeCommand constructs an optimized Claude command with proper effort and RTK usage
func (o *Optimizer) BuildClaudeCommand(operation OperationType, workflowType string, baseCmd []string, context map[string]interface{}) ([]string, string) {
	optimizedCmd := make([]string, len(baseCmd))
	copy(optimizedCmd, baseCmd)

	var optimizationApplied string

	// Determine optimal effort level
	effortLevel := o.GetOptimalEffortLevel(operation, workflowType, context)

	// Apply effort level
	switch effortLevel {
	case EffortMax:
		optimizedCmd = append(optimizedCmd, "--effort", "max")
		optimizationApplied = "max_effort"
	case EffortMedium:
		optimizedCmd = append(optimizedCmd, "--effort", "medium")
		optimizationApplied = "medium_effort"
	case EffortLow:
		optimizedCmd = append(optimizedCmd, "--effort", "low")
		optimizationApplied = "low_effort"
	}

	// Apply RTK optimization for CLI operations
	if o.config.RTKEnabled && (operation == OpCLI || o.shouldUseRTK(baseCmd)) {
		// Prepend rtk if not already present
		if len(optimizedCmd) == 0 || optimizedCmd[0] != "rtk" {
			optimizedCmd = append([]string{"rtk"}, optimizedCmd...)
			if optimizationApplied == "" {
				optimizationApplied = "rtk"
			} else {
				optimizationApplied += "+rtk"
			}
		}
	}

	return optimizedCmd, optimizationApplied
}

// shouldUseRTK determines if RTK should be applied to a command
func (o *Optimizer) shouldUseRTK(cmd []string) bool {
	if len(cmd) == 0 {
		return false
	}

	// Commands that benefit from RTK optimization
	rtkCommands := map[string]bool{
		"git":  true,
		"grep": true,
		"find": true,
		"ls":   true,
		"cat":  true,
		"head": true,
		"tail": true,
		"diff": true,
		"sort": true,
		"uniq": true,
		"wc":   true,
		"awk":  true,
		"sed":  true,
		"curl": true,
		"jq":   true,
	}

	return rtkCommands[cmd[0]]
}

// GetAvailableStrategies returns all available optimization strategies
func (o *Optimizer) GetAvailableStrategies() []OptimizationStrategy {
	return []OptimizationStrategy{
		{
			Name:             "RTK CLI Optimization",
			Description:      "Use RTK (Rust Token Killer) for 60-90% savings on CLI operations",
			EstimatedSavings: 0.75, // 75% average
			Complexity:       "low",
			AutoApplicable:   true,
		},
		{
			Name:             "Effort Level Optimization",
			Description:      "Use appropriate Claude effort levels (low/medium/max) based on operation complexity",
			EstimatedSavings: 0.40, // 40% savings by not over-using max effort
			Complexity:       "low",
			AutoApplicable:   true,
		},
		{
			Name:             "Context Caching",
			Description:      "Cache analysis results and reuse for similar operations",
			EstimatedSavings: 0.30, // 30% savings on repeated operations
			Complexity:       "medium",
			AutoApplicable:   true,
		},
		{
			Name:             "Prompt Compression",
			Description:      "Compress verbose prompts while preserving meaning",
			EstimatedSavings: 0.25, // 25% savings on prompt tokens
			Complexity:       "medium",
			AutoApplicable:   false, // Requires review
		},
		{
			Name:             "Batch Processing",
			Description:      "Group similar operations to reduce context switching overhead",
			EstimatedSavings: 0.20, // 20% savings on workflow overhead
			Complexity:       "high",
			AutoApplicable:   true,
		},
		{
			Name:             "Lazy Evaluation",
			Description:      "Defer expensive operations until results are actually needed",
			EstimatedSavings: 0.35, // 35% savings by avoiding unnecessary work
			Complexity:       "high",
			AutoApplicable:   false, // Requires workflow redesign
		},
	}
}

// ApplyOptimization applies a specific optimization strategy
func (o *Optimizer) ApplyOptimization(ctx context.Context, strategy string, operation OperationType, params map[string]interface{}) (*OptimizationResult, error) {
	result := &OptimizationResult{
		Strategy:    strategy,
		Applied:     false,
		TokensSaved: 0,
		Error:       "",
	}

	switch strategy {
	case "RTK CLI Optimization":
		if o.config.RTKEnabled {
			result.Applied = true
			result.TokensSaved = o.estimateRTKSavings(operation, params)
		} else {
			result.Error = "RTK not enabled in configuration"
		}

	case "Effort Level Optimization":
		// This is applied during command building
		result.Applied = true
		result.TokensSaved = o.estimateEffortSavings(operation, params)

	case "Context Caching":
		result.Applied = true
		result.TokensSaved = o.estimateContextCacheSavings(operation, params)

	default:
		result.Error = fmt.Sprintf("unknown optimization strategy: %s", strategy)
	}

	return result, nil
}

// OptimizationResult represents the result of applying an optimization
type OptimizationResult struct {
	Strategy    string `json:"strategy"`
	Applied     bool   `json:"applied"`
	TokensSaved int    `json:"tokens_saved"`
	Error       string `json:"error,omitempty"`
}

// estimateRTKSavings estimates token savings from RTK usage
func (o *Optimizer) estimateRTKSavings(operation OperationType, params map[string]interface{}) int {
	if operation == OpCLI {
		// RTK typically saves 60-90% on CLI operations
		baseTokens := 100 // Estimated base CLI operation cost
		if cmdLength, exists := params["command_length"]; exists {
			if length, ok := cmdLength.(int); ok {
				baseTokens = length * 2 // Rough estimation
			}
		}
		return int(float64(baseTokens) * 0.75) // 75% average savings
	}
	return 0
}

// estimateEffortSavings estimates savings from proper effort level usage
func (o *Optimizer) estimateEffortSavings(operation OperationType, params map[string]interface{}) int {
	// Savings come from not using max effort when medium/low would suffice
	if operation == OpGeneration || operation == OpValidation {
		// These operations often over-use max effort
		return 500 // Estimated token savings from using medium instead of max
	}
	return 0
}

// estimateContextCacheSavings estimates savings from context caching
func (o *Optimizer) estimateContextCacheSavings(operation OperationType, params map[string]interface{}) int {
	if operation == OpAnalysis {
		// Cache hit can save significant analysis overhead
		return 1000 // Estimated savings from cache hit
	}
	return 200 // Modest savings from general caching
}

// GenerateOptimizationPlan creates a plan for optimizing token usage
func (o *Optimizer) GenerateOptimizationPlan(workflowType string) *OptimizationPlan {
	strategies := o.GetAvailableStrategies()

	plan := &OptimizationPlan{
		WorkflowType: workflowType,
		Strategies:   []SelectedStrategy{},
	}

	// Select strategies based on workflow type and current usage
	for _, strategy := range strategies {
		if o.shouldApplyStrategy(strategy, workflowType) {
			plan.Strategies = append(plan.Strategies, SelectedStrategy{
				Strategy:         strategy,
				Priority:         o.calculatePriority(strategy, workflowType),
				EstimatedSavings: o.estimateStrategySavings(strategy, workflowType),
				Implementation:   o.getImplementationSteps(strategy, workflowType),
			})
		}
	}

	return plan
}

// OptimizationPlan represents a plan for optimizing a workflow
type OptimizationPlan struct {
	WorkflowType string             `json:"workflow_type"`
	Strategies   []SelectedStrategy `json:"strategies"`
}

// SelectedStrategy represents a strategy selected for optimization
type SelectedStrategy struct {
	Strategy         OptimizationStrategy `json:"strategy"`
	Priority         int                  `json:"priority"`          // 1-5, higher is more important
	EstimatedSavings int                  `json:"estimated_savings"` // Estimated tokens saved
	Implementation   []string             `json:"implementation"`    // Implementation steps
}

// shouldApplyStrategy determines if a strategy should be applied to a workflow
func (o *Optimizer) shouldApplyStrategy(strategy OptimizationStrategy, workflowType string) bool {
	// Always apply auto-applicable strategies
	if strategy.AutoApplicable {
		return true
	}

	// Workflow-specific logic
	switch workflowType {
	case "GhidraAutomationWorkflow":
		// Ghidra benefits from effort optimization and caching
		return strategy.Name == "Effort Level Optimization" || strategy.Name == "Context Caching"
	case "ParallelHuntingWorkflow":
		// Parallel hunting benefits from batch processing
		return strategy.Name == "Batch Processing"
	default:
		return false
	}
}

// calculatePriority calculates priority for a strategy
func (o *Optimizer) calculatePriority(strategy OptimizationStrategy, workflowType string) int {
	basePriority := 3

	// Higher savings = higher priority
	if strategy.EstimatedSavings > 0.5 {
		basePriority += 2
	} else if strategy.EstimatedSavings > 0.3 {
		basePriority += 1
	}

	// Lower complexity = higher priority
	switch strategy.Complexity {
	case "low":
		basePriority += 1
	case "high":
		basePriority -= 1
	}

	// Auto-applicable strategies get priority boost
	if strategy.AutoApplicable {
		basePriority += 1
	}

	// Clamp to 1-5 range
	if basePriority > 5 {
		basePriority = 5
	} else if basePriority < 1 {
		basePriority = 1
	}

	return basePriority
}

// estimateStrategySavings estimates token savings for a strategy in a specific workflow
func (o *Optimizer) estimateStrategySavings(strategy OptimizationStrategy, workflowType string) int {
	// Get current usage for this workflow from tracker
	totalUsage := o.tracker.GetTotalUsage()
	workflowTokens := totalUsage.TopWorkflows[workflowType]

	if workflowTokens == 0 {
		workflowTokens = 5000 // Default estimate
	}

	return int(float64(workflowTokens) * strategy.EstimatedSavings)
}

// getImplementationSteps provides implementation steps for a strategy
func (o *Optimizer) getImplementationSteps(strategy OptimizationStrategy, workflowType string) []string {
	switch strategy.Name {
	case "RTK CLI Optimization":
		return []string{
			"Enable RTK in configuration",
			"Update commands to use 'rtk' prefix",
			"Add RTK auto-detection to command builder",
		}
	case "Effort Level Optimization":
		return []string{
			"Implement effort level detection based on operation type",
			"Add context-aware effort selection",
			"Use max effort only for complex analysis/exploitation",
		}
	case "Context Caching":
		return []string{
			"Implement cache for analysis results",
			"Add cache key generation based on operation parameters",
			"Set appropriate cache TTL",
		}
	default:
		return []string{"Implementation details not available"}
	}
}
