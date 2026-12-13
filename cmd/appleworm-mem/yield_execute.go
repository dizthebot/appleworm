package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

// exitYieldIntentNotRunnable is the dedicated process exit code for the
// "lead does not derive a runnable intent" class. It is intentionally distinct
// from 1 (generic failure) and 2 (flag parse / usage error, used by
// flag.ExitOnError) so the runner (runner/hunt-orchestrator.mjs) can key off a
// STRUCTURED signal instead of substring-matching stderr. A not-runnable intent
// means the flags were correct but the CVE row is structurally not diffable/
// triageable/mutatable under this kind right now (wrong product, kernel-only
// input, caches not staged, no diffable image); it must route as a structural
// hold, never as invalid-command/modify which would poison a viable CVE lead.
const exitYieldIntentNotRunnable = 3

// yieldIntentNotRunnableError marks a lead that does not derive a runnable
// intent under the requested kind. It is NOT a malformed command. Callers match
// it with errors.As (not a message substring) and map it to
// exitYieldIntentNotRunnable.
type yieldIntentNotRunnableError struct {
	Kind string
	Lead string
}

func (e *yieldIntentNotRunnableError) Error() string {
	return fmt.Sprintf("lead %s does not derive a runnable %s intent", e.Lead, e.Kind)
}

type yieldExecuteResult struct {
	Kind            string `json:"kind"`
	LeadKey         string `json:"lead_key"`
	NextCommand     string `json:"next_command,omitempty"`
	Artifact        string `json:"artifact,omitempty"`
	FromCache       bool   `json:"from_cache,omitempty"`
	LeadCount       int    `json:"lead_count,omitempty"`
	Marked          bool   `json:"marked,omitempty"`
	Status          string `json:"status,omitempty"`
	Skipped         bool   `json:"skipped,omitempty"`
	MutationID      string `json:"mutation_id,omitempty"`
	RecipePath      string `json:"recipe_path,omitempty"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
	DeadlineSeconds int    `json:"deadline_seconds,omitempty"`
}

func cmdYieldExecute(args []string) {
	fs := flag.NewFlagSet("yield-plan execute", flag.ExitOnError)
	kind := fs.String("kind", "", "typed execution intent kind")
	lead := fs.String("lead", "", "lead key to execute")
	jsonOut := fs.Bool("json", false, "emit JSON result")
	dryRun := fs.Bool("dry-run", false, "derive and validate the typed intent without executing")
	deadlineSeconds := fs.Int("deadline-seconds", 0, "widen (never shorten) the apple-cve-variant-diff executor deadline; used by the out-of-cycle over-cap drain")
	_ = fs.Parse(args)
	ctx := withVariantDiffDeadlineOverride(context.Background(), *deadlineSeconds)
	result, err := executeYieldIntentForLead(ctx, strings.TrimSpace(*kind), strings.TrimSpace(*lead), *dryRun, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "yield-plan execute:", err)
		var notRunnable *yieldIntentNotRunnableError
		if errors.As(err, &notRunnable) {
			os.Exit(exitYieldIntentNotRunnable)
		}
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(result)
		return
	}
	if result.NextCommand != "" {
		fmt.Println(result.NextCommand)
		return
	}
	if result.Skipped {
		if result.Artifact != "" {
			fmt.Printf("skipped kind=%s lead=%s artifact=%s status=%s\n", result.Kind, result.LeadKey, result.Artifact, result.Status)
		} else {
			fmt.Printf("skipped kind=%s lead=%s status=%s\n", result.Kind, result.LeadKey, result.Status)
		}
	} else if result.Artifact != "" {
		fmt.Printf("executed kind=%s lead=%s artifact=%s leads=%d marked=%v status=%s\n",
			result.Kind, result.LeadKey, result.Artifact, result.LeadCount, result.Marked, result.Status)
	} else {
		fmt.Printf("executed kind=%s lead=%s marked=%v status=%s\n",
			result.Kind, result.LeadKey, result.Marked, result.Status)
	}
}

func executeYieldIntentForLead(ctx context.Context, kind, lead string, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	switch strings.TrimSpace(kind) {
	case yieldQueueKindZeroClickScout:
		// Reuse the queue producer's admission and output contract. In particular,
		// a stale or closed lead must not borrow a different cue's scout command.
		for _, item := range yieldNextFromZeroClickScouts(yieldNextOptions{PackageRoot: "submissions"}) {
			if item.LeadKey == lead && item.NextCommand != "" {
				return yieldExecuteResult{Kind: kind, LeadKey: lead, Status: item.Status, NextCommand: item.NextCommand}, nil
			}
		}
		return yieldExecuteResult{}, &yieldIntentNotRunnableError{Kind: kind, Lead: lead}
	case "cve-miss-review":
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		row, err := appleCVEFindLeadRow(ctx, store, lead)
		if err != nil {
			return yieldExecuteResult{}, err
		}
		status := strings.ToLower(strings.TrimSpace(row.MissReviewStatus))
		if status == "" {
			status = "required"
		}
		if status != "required" && status != "in-progress" {
			return yieldExecuteResult{}, &yieldIntentNotRunnableError{Kind: kind, Lead: lead}
		}
		return yieldExecuteResult{
			Kind: "cve-miss-review", LeadKey: row.LeadKey, Status: status,
			NextCommand: fmt.Sprintf("./bin/appleworm-mem apple-cves leads -lead %s -include-blocked -json && %s",
				shellQuote(row.LeadKey), shellPrintLine(fmt.Sprintf("NEXT: review the exact CVE and durable APPLEWORM change, then run ./bin/appleworm-mem apple-cves mark-miss-review -lead %s -status complete -root-cause typed-root-cause -appleworm-change typed-change -evidence landed-artifact", row.LeadKey))),
		}, nil
	case "apple-cve-variant-diff":
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		row, err := appleCVEFindLeadRow(ctx, store, lead)
		if err != nil {
			return yieldExecuteResult{}, err
		}
		intent, ok := appleCVEVariantDiffIntentForRow(row)
		if !ok {
			return yieldExecuteResult{}, &yieldIntentNotRunnableError{Kind: "apple-cve-variant-diff", Lead: lead}
		}
		applyVariantDiffDeadlineOverride(ctx, intent)
		return executeAppleCVEVariantDiffIntent(ctx, store, intent, dryRun, stdout, stderr)
	case "apple-cve-variant-triage":
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		row, err := appleCVEFindLeadRow(ctx, store, lead)
		if err != nil {
			return yieldExecuteResult{}, err
		}
		intent, ok := appleCVEVariantTriageIntentForRow(row)
		if !ok {
			return yieldExecuteResult{}, &yieldIntentNotRunnableError{Kind: "apple-cve-variant-triage", Lead: lead}
		}
		return executeAppleCVEVariantTriageIntent(ctx, store, intent, dryRun, stdout, stderr)
	case "apple-cve-variant-mutation":
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		row, err := appleCVEFindLeadRow(ctx, store, lead)
		if err != nil {
			return yieldExecuteResult{}, err
		}
		intent, _, _, ok := appleCVEVariantMutationIntentForRow(row, feedbackRecordsForYieldNext(0))
		if !ok {
			return yieldExecuteResult{}, &yieldIntentNotRunnableError{Kind: "apple-cve-variant-mutation", Lead: lead}
		}
		return executeAppleCVEVariantMutationIntent(ctx, store, intent, dryRun, stdout, stderr)
	case "":
		return yieldExecuteResult{}, errors.New("-kind required")
	default:
		return yieldExecuteResult{}, fmt.Errorf("unsupported intent kind %q", kind)
	}
}

func executeAppleCVEVariantDiffIntent(ctx context.Context, store *intelligence.AppleCVEStore, intent *appleCVEVariantDiffIntent, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	if intent == nil {
		return yieldExecuteResult{}, errors.New("nil apple-cve-variant-diff intent")
	}
	if intent.Kernel {
		return executeAppleCVEKernelVariantDiffIntent(ctx, store, intent, dryRun, stdout, stderr)
	}
	result := yieldExecuteResult{
		Kind:     "apple-cve-variant-diff",
		LeadKey:  intent.LeadKey,
		Artifact: intent.Artifact,
	}
	opts := intent.diffOptions()
	if opts.Timeout > 0 {
		result.TimeoutSeconds = int(opts.Timeout.Seconds())
	}
	if opts.Deadline > 0 {
		result.DeadlineSeconds = int(opts.Deadline.Seconds())
	}
	if dryRun {
		return result, nil
	}
	release, acquired, err := acquireYieldExecutionLock(result.Kind, result.LeadKey)
	if err != nil {
		return result, err
	}
	if !acquired {
		result.Skipped = true
		result.Status = "in-progress"
		return result, nil
	}
	defer release()
	// `yield-plan execute` and the Go overseer return typed execution summaries.
	// The raw diff JSON is already persisted at intent.Artifact; streaming it here
	// pollutes supervisor logs and burns model context when the overseer is watched.
	diffResult, err := runAppleCVEVariantDiffOptions(opts, io.Discard, stderr, os.Exit)
	if err != nil {
		return result, err
	}
	result.FromCache = diffResult.FromCache
	result.LeadCount = len(diffResult.Leads)
	if strings.TrimSpace(intent.Artifact) == "" {
		return result, errors.New("variant-diff intent has no artifact path")
	}
	info, err := os.Stat(intent.Artifact)
	if err != nil {
		return result, fmt.Errorf("variant-diff artifact missing: %w", err)
	}
	if info.Size() == 0 {
		return result, fmt.Errorf("variant-diff artifact is empty: %s", intent.Artifact)
	}
	if err := finalizeAppleCVEVariantDiffIntentArtifact(ctx, store, intent, &result); err != nil {
		return result, err
	}
	return result, nil
}

var runAppleCVEVariantDiffOptions = runDiffOptions

type appleCVEKernelVariantDiffSummary struct {
	Platform    string   `json:"platform"`
	Blocker     string   `json:"blocker"`
	DiffedPairs int      `json:"diffed_pairs"`
	MarkedRows  int      `json:"marked_rows"`
	FailedPairs []string `json:"failed_pairs"`
	Pairs       []struct {
		Pair     string   `json:"pair"`
		Artifact string   `json:"artifact"`
		Diffed   bool     `json:"diffed"`
		Blocker  string   `json:"blocker"`
		Marked   []string `json:"marked"`
	} `json:"pairs"`
}

var runAppleCVEKernelVariantDiffScript = func(ctx context.Context, platform string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, "python3", "scripts/variant-kernel-diff.py", "--platform", platform, "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func executeAppleCVEKernelVariantDiffIntent(ctx context.Context, store *intelligence.AppleCVEStore, intent *appleCVEVariantDiffIntent, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	result := yieldExecuteResult{
		Kind:            "apple-cve-variant-diff",
		LeadKey:         intent.LeadKey,
		Artifact:        intent.Artifact,
		DeadlineSeconds: intent.DeadlineSeconds,
	}
	if dryRun {
		return result, nil
	}
	release, acquired, err := acquireYieldExecutionLock(result.Kind, result.LeadKey)
	if err != nil {
		return result, err
	}
	if !acquired {
		result.Skipped = true
		result.Status = "in-progress"
		return result, nil
	}
	defer release()

	runCtx := ctx
	cancel := func() {}
	if intent.DeadlineSeconds > 0 {
		runCtx, cancel = context.WithTimeout(ctx, time.Duration(intent.DeadlineSeconds)*time.Second)
	}
	defer cancel()
	platform := strings.TrimSpace(intent.Platform)
	if platform == "" {
		platform = "macos"
	}
	out, errOut, err := runAppleCVEKernelVariantDiffScript(runCtx, platform)
	if err != nil {
		detail := strings.TrimSpace(string(errOut))
		if detail == "" {
			detail = strings.TrimSpace(string(out))
		}
		if len(detail) > 500 {
			detail = detail[:500]
		}
		return result, fmt.Errorf("kernel variant-diff failed: %w: %s", err, detail)
	}
	var summary appleCVEKernelVariantDiffSummary
	if len(bytes.TrimSpace(out)) > 0 {
		if err := json.Unmarshal(out, &summary); err != nil {
			return result, fmt.Errorf("kernel variant-diff summary is not JSON: %w", err)
		}
	}
	result.LeadCount = len(summary.Pairs)
	if strings.TrimSpace(summary.Blocker) != "" {
		result.Skipped = true
		result.Status = strings.TrimSpace(summary.Blocker)
		return result, nil
	}
	if len(summary.FailedPairs) > 0 {
		return result, fmt.Errorf("kernel variant-diff failed pairs: %s", strings.Join(summary.FailedPairs, ","))
	}
	if strings.TrimSpace(intent.Artifact) == "" {
		return result, errors.New("kernel variant-diff intent has no artifact path")
	}
	info, err := os.Stat(intent.Artifact)
	if err != nil {
		return result, fmt.Errorf("kernel variant-diff artifact missing: %w", err)
	}
	if info.Size() == 0 {
		return result, fmt.Errorf("kernel variant-diff artifact is empty: %s", intent.Artifact)
	}
	if store == nil {
		result.Status = "artifact-ready"
		return result, nil
	}
	row, err := appleCVEFindLeadRow(ctx, store, intent.LeadKey)
	if err != nil {
		return result, err
	}
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	if status == "diffed" {
		result.Marked = true
		result.Status = "diffed"
		return result, nil
	}
	if status != "needs-diff" || substatus != "queued-diff" {
		result.Skipped = true
		result.Status = strings.Trim(strings.Join([]string{row.Status, row.StatusSubstatus}, "/"), "/")
		return result, nil
	}
	evidence := appleCVEKernelVariantDiffParkingEvidence(intent, row)
	// Same contract as the dylib path below: forward the concrete target images so
	// the needs-diff/changed-leaf-required mark persists instead of failing the
	// evidence validator and exiting 1 (misclassified invalid-command).
	mark, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, intent.LeadKey, "needs-diff", evidence, appleCVEMarkStatusContextOverride{
		Substatus: intelligence.AppleCVESubstatusChangedLeafRequired,
		Reason:    "kernel variant diff completed without a concrete CVE-specific changed leaf",
	}, intelligence.AppleCVEBlockerNone, intent.Images...)
	if err != nil {
		return result, err
	}
	result.Marked = true
	result.Status = mark.Status + "/" + intelligence.AppleCVESubstatusChangedLeafRequired
	return result, nil
}

func appleCVEKernelVariantDiffParkingEvidence(intent *appleCVEVariantDiffIntent, row intelligence.AppleCVEMatrixRow) string {
	if intent == nil {
		return ""
	}
	parts := []string{strings.TrimSpace(intent.Artifact)}
	if oldCache := strings.TrimSpace(intent.OldCache); oldCache != "" {
		parts = append(parts, "old="+oldCache)
	}
	if newCache := strings.TrimSpace(intent.NewCache); newCache != "" {
		parts = append(parts, "new="+newCache)
	}
	targets := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	if len(targets) == 0 {
		targets = preferredAppleCVEConcreteTargetsForComponent(appleCVEComponentImagesOnly(row), row.Component)
	}
	if len(targets) > 0 {
		parts = append(parts, "image="+targets[0])
	}
	return strings.Join(uniqueNonEmptyStrings(parts), " ")
}

func acquireYieldExecutionLock(kind, lead string) (func(), bool, error) {
	key := compactLeadKey(strings.Join([]string{strings.TrimSpace(kind), strings.TrimSpace(lead)}, "-"))
	if key == "" {
		key = "unknown"
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(kind) + "\x00" + strings.TrimSpace(lead)))
	lockDir := filepath.Join(learning.DataRoot(), "yield-execute-locks")
	if err := os.MkdirAll(lockDir, 0o755); err != nil {
		return nil, false, err
	}
	lockPath := filepath.Join(lockDir, fmt.Sprintf("%s-%s.lock", key, hex.EncodeToString(sum[:])[:12]))
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(fmt.Sprintf("pid=%d kind=%s lead=%s started=%s", os.Getpid(), kind, lead, time.Now().UTC().Format(time.RFC3339))), 0)
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = f.Truncate(0)
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, true, nil
}

func finalizeAppleCVEVariantDiffIntentArtifact(ctx context.Context, store *intelligence.AppleCVEStore, intent *appleCVEVariantDiffIntent, result *yieldExecuteResult) error {
	if intent == nil {
		return errors.New("nil apple-cve-variant-diff intent")
	}
	if strings.TrimSpace(intent.Artifact) == "" {
		return errors.New("variant-diff intent has no artifact path")
	}
	if result == nil {
		result = &yieldExecuteResult{}
	}
	expectedLeaf := strings.TrimSpace(intent.ExpectedLeaf)
	hasLeaf, err := appleCVEVariantDiffArtifactHasAttributedLeaf(intent.Artifact, expectedLeaf)
	if err != nil {
		return err
	}
	if !hasLeaf && expectedLeaf != "" {
		return fmt.Errorf("variant-diff artifact %s does not contain expected leaf %q", intent.Artifact, expectedLeaf)
	}
	if hasLeaf {
		if store == nil {
			result.Status = "diffed"
			return nil
		}
		mark, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, intent.LeadKey, "diffed", intent.Artifact, appleCVEMarkStatusContextOverride{}, "")
		if err != nil {
			return err
		}
		result.Marked = true
		result.Status = mark.Status
		return nil
	}
	if store == nil {
		result.Status = "needs-diff/" + intelligence.AppleCVESubstatusChangedLeafRequired
		return nil
	}
	// Forward the concrete target images this diff was run against (same as the
	// variant-triage mark path). A "diff completed, no concrete changed leaf"
	// outcome is a legitimate structural result: the row stays needs-diff/
	// changed-leaf-required. Without the targets the mark-evidence validator's
	// hasConcreteTarget check rejects the auto-generated artifact evidence
	// ("needs-diff evidence must name a concrete target image"), turning a
	// successful structural outcome into a plain error -> exit 1 -> the runner
	// misclassifies it invalid-command/invalid/modify and poisons a viable CVE
	// lead. appleCVEVariantDiffIntentForRow guarantees intent.Images is non-empty
	// whenever the intent derives at all, so this always satisfies the validator.
	mark, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, intent.LeadKey, "needs-diff", intent.Artifact, appleCVEMarkStatusContextOverride{
		Substatus: intelligence.AppleCVESubstatusChangedLeafRequired,
		Reason:    "targeted variant diff completed without a concrete CVE-specific changed leaf",
	}, intelligence.AppleCVEBlockerNone, intent.Images...)
	if err != nil {
		return err
	}
	result.Marked = true
	result.Status = mark.Status + "/" + intelligence.AppleCVESubstatusChangedLeafRequired
	return nil
}

func (intent *appleCVEVariantDiffIntent) diffOptions() diffCommandOptions {
	if intent == nil {
		return diffCommandOptions{}
	}
	timeout := time.Duration(intent.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	deadline := time.Duration(intent.DeadlineSeconds) * time.Second
	maxLeads := intent.MaxLeads
	if maxLeads <= 0 {
		maxLeads = 100
	}
	top := intent.Top
	if top <= 0 {
		top = 20
	}
	return diffCommandOptions{
		OldVersion:       strings.TrimSpace(intent.OldVersion),
		NewVersion:       strings.TrimSpace(intent.NewVersion),
		OldBuild:         strings.TrimSpace(intent.OldBuild),
		NewBuild:         strings.TrimSpace(intent.NewBuild),
		OldDyldCachePath: strings.TrimSpace(intent.OldCache),
		NewDyldCachePath: strings.TrimSpace(intent.NewCache),
		TargetImages:     append([]string(nil), intent.Images...),
		TargetSymbols:    append([]string(nil), intent.TargetSymbols...),
		DyldArch:         "arm64e",
		Platform:         "macos",
		MaxLeads:         maxLeads,
		Top:              top,
		WorkDir:          strings.TrimSpace(intent.WorkDir),
		MinFreeGB:        2.0,
		Timeout:          timeout,
		Deadline:         deadline,
	}
}

func appleCVEVariantDiffArtifactHasAttributedLeaf(path, expected string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return false, err
	}
	expectedID := appleCVEVariantLeafIdentity(expected)
	for _, row := range rows {
		if !appleCVEVariantDiffConcreteLeafRow(row) {
			continue
		}
		if expectedID == "" {
			return true, nil
		}
		for _, key := range []string{"target_function", "changed_function", "sibling_function"} {
			if appleCVEVariantLeafMatches(appleCVEVariantDiffString(row[key]), expectedID) {
				return true, nil
			}
		}
	}
	return false, nil
}

func appleCVEVariantDiffConcreteLeafRow(row map[string]any) bool {
	if strings.TrimSpace(appleCVEVariantDiffString(row["target_binary"])) == "" {
		return false
	}
	if appleCVEVariantDiffRecompileOrFileHashRow(row) {
		return false
	}
	hasFunction := false
	for _, key := range []string{"target_function", "changed_function", "sibling_function"} {
		if !appleCVEVariantDiffPlaceholderFunction(appleCVEVariantDiffString(row[key])) {
			hasFunction = true
			break
		}
	}
	if !hasFunction {
		return false
	}
	return appleCVEVariantDiffSemanticEvidence(row)
}

func appleCVEVariantDiffRecompileOrFileHashRow(row map[string]any) bool {
	if appleCVEVariantDiffTrueish(appleCVEVariantDiffMetadata(row, "recompile_dominated")) {
		return true
	}
	if strings.EqualFold(appleCVEVariantDiffMetadata(row, "function_starts_status"), "recompile-dominated") {
		return true
	}
	if strings.EqualFold(appleCVEVariantDiffMetadata(row, "target_function_source"), "file-hash-marker") {
		return true
	}
	return strings.EqualFold(appleCVEVariantDiffString(row["lead_type"]), "modified_surface_binary")
}

func appleCVEVariantDiffSemanticEvidence(row map[string]any) bool {
	text := strings.ToLower(strings.Join([]string{
		appleCVEVariantDiffString(row["lead_type"]),
		appleCVEVariantDiffString(row["hypothesis"]),
		appleCVEVariantDiffString(row["evidence"]),
		appleCVEVariantDiffMetadata(row, "target_function_source"),
	}, " "))
	if strings.Contains(text, "standalone component file sha256 changed") || strings.Contains(text, "file-hash-marker") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(appleCVEVariantDiffString(row["lead_type"]))) {
	case "patched_function", "changed_function", "sibling_function", "patched_predicate":
		return true
	}
	for _, token := range []string{"semantic", "guard", "bounds", "overflow", "underflow", "use-after-free", "uaf", "oob", "function-starts-body-hash"} {
		if strings.Contains(text, token) {
			return true
		}
	}
	return false
}

func appleCVEVariantDiffPlaceholderFunction(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.HasSuffix(value, "_file_hash_diff") {
		return true
	}
	switch value {
	case "standalone_binary_file_hash_diff", "standalone_component_file_hash_diff", "binary_file_hash_diff", "file_hash_diff":
		return true
	default:
		return false
	}
}

func appleCVEVariantLeafMatches(value, expectedID string) bool {
	valueID := appleCVEVariantLeafIdentity(value)
	if valueID == expectedID {
		return true
	}
	if strings.HasSuffix(expectedID, "(...)") {
		prefix := strings.TrimSuffix(expectedID, "(...)")
		return strings.HasPrefix(valueID, prefix+"(")
	}
	return false
}

func appleCVEVariantLeafIdentity(value string) string {
	var b bytes.Buffer
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func appleCVEVariantDiffMetadata(row map[string]any, key string) string {
	meta, _ := row["metadata"].(map[string]any)
	if meta == nil {
		return ""
	}
	return appleCVEVariantDiffString(meta[key])
}

func appleCVEVariantDiffString(value any) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func appleCVEVariantDiffTrueish(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func executeAppleCVEVariantMutationIntent(ctx context.Context, store *intelligence.AppleCVEStore, intent *appleCVEVariantMutationIntent, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	if intent == nil {
		return yieldExecuteResult{}, errors.New("nil apple-cve-variant-mutation intent")
	}
	result := yieldExecuteResult{
		Kind:     "apple-cve-variant-mutation",
		LeadKey:  intent.LeadKey,
		Artifact: intent.MutationPlanArtifact,
		Status:   "mutation-required",
	}
	if strings.TrimSpace(intent.SourceArtifact) == "" {
		return result, errors.New("variant-mutation intent has no source artifact")
	}
	source, err := os.ReadFile(intent.SourceArtifact)
	if err != nil {
		return result, fmt.Errorf("read variant-mutation source artifact: %w", err)
	}
	maxBytes := intent.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	if len(source) == 0 {
		return result, fmt.Errorf("variant-mutation source artifact is empty: %s", intent.SourceArtifact)
	}
	if len(source) > maxBytes {
		return result, fmt.Errorf("variant-mutation source artifact exceeds %d bytes: %s", maxBytes, intent.SourceArtifact)
	}
	if !appleCVEFeedbackArtifactShowsTargetTriggered(intent.SourceArtifact) {
		return result, fmt.Errorf("variant-mutation source artifact lacks TARGET_TRIGGER_SENT=true marker: %s", intent.SourceArtifact)
	}
	recipe, recipePath, ok, noRecipeReason, err := selectAppleCVEVariantMutationRecipe(intent, source)
	if err != nil {
		return result, err
	}
	if ok {
		result.Status = "mutation-plan-ready"
		result.MutationID = strings.TrimSpace(recipe.MutationID)
		result.RecipePath = strings.TrimSpace(recipePath)
		if timeout := appleCVEVariantMutationRecipeTimeout(recipe); timeout > 0 {
			result.TimeoutSeconds = int(timeout.Seconds())
		}
	} else {
		result.Status = appleCVEVariantMutationNoRecipeStatus(noRecipeReason)
	}
	if dryRun {
		return result, nil
	}
	if strings.TrimSpace(intent.MutationPlanArtifact) == "" {
		return result, errors.New("variant-mutation intent has no mutation plan artifact path")
	}
	if err := os.MkdirAll(filepath.Dir(intent.MutationPlanArtifact), 0o755); err != nil {
		return result, err
	}
	row := intelligence.AppleCVEMatrixRow{LeadKey: intent.LeadKey}
	if store != nil {
		if found, err := appleCVEFindLeadRow(ctx, store, intent.LeadKey); err == nil {
			row = found
		}
	}
	body := renderAppleCVEVariantMutationPlanArtifact(row, intent, source)
	if ok {
		body = appendAppleCVEVariantMutationPlanNext(body, recipe, recipePath)
	}
	if err := os.WriteFile(intent.MutationPlanArtifact, []byte(body), 0o644); err != nil {
		return result, err
	}
	result.LeadCount = 1
	result.Status = "mutation-plan-ready"
	if !ok {
		if err := recordAppleCVEVariantMutationNoRecipe(intent, recipePath, source, noRecipeReason); err != nil {
			return result, err
		}
		result.Status = appleCVEVariantMutationNoRecipeStatus(noRecipeReason)
		return result, nil
	}
	runResult, err := executeAppleCVEVariantMutationRecipe(ctx, intent, recipe, recipePath, source)
	result.Artifact = firstNonEmpty([]string{runResult.Artifact, result.Artifact}, result.Artifact)
	result.Status = runResult.Status
	if err != nil {
		return result, err
	}
	return result, nil
}

func renderAppleCVEVariantMutationPlanArtifact(row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantMutationIntent, source []byte) string {
	sum := sha256.Sum256(source)
	targetTrigger, _ := appleCVEFeedbackArtifactTargetTriggerValue(source)
	var b strings.Builder
	b.WriteString("# APPLEWORM Variant Mutation Plan\n\n")
	b.WriteString("PLAN_STATE: mutation-required\n")
	b.WriteString("LEAD: " + strings.TrimSpace(intent.LeadKey) + "\n")
	if row.CVEID != "" {
		b.WriteString("CVE: " + strings.TrimSpace(row.CVEID) + "\n")
	}
	if row.Component != "" {
		b.WriteString("COMPONENT: " + strings.TrimSpace(row.Component) + "\n")
	}
	b.WriteString("SOURCE_ARTIFACT: " + strings.TrimSpace(intent.SourceArtifact) + "\n")
	b.WriteString("SOURCE_ARTIFACT_SHA256: " + hex.EncodeToString(sum[:]) + "\n")
	b.WriteString("TARGET_TRIGGER_SENT: " + strings.TrimSpace(targetTrigger) + "\n")
	if target := strings.TrimSpace(intent.Target); target != "" {
		b.WriteString("TARGET: " + target + "\n")
	}
	if boundary := strings.TrimSpace(intent.Boundary); boundary != "" {
		b.WriteString("BOUNDARY: " + boundary + "\n")
	}
	if input := strings.TrimSpace(intent.Input); input != "" {
		b.WriteString("INPUT: " + input + "\n")
	}
	if images := uniqueNonEmptyStrings(intent.TargetImages); len(images) > 0 {
		b.WriteString("TARGET_IMAGES: " + strings.Join(images, ",") + "\n")
	}
	if provenance := strings.TrimSpace(intent.Provenance); provenance != "" {
		b.WriteString("PROVENANCE: " + provenance + "\n")
	}
	if oracle := strings.TrimSpace(intent.PreviousOracleResult); oracle != "" {
		b.WriteString("PREVIOUS_ORACLE_RESULT: " + singleLineForMutationPlan(oracle, 700) + "\n")
	}
	b.WriteString("\n## Contract\n\n")
	b.WriteString("- Derive exactly one structure-preserving mutation from SOURCE_ARTIFACT.\n")
	b.WriteString("- Run the mutation through SIP-on verify-vm against the current target build.\n")
	b.WriteString("- Record the paired feedback observation with the new verify-vm artifact.\n")
	b.WriteString("- If Gate-0 fires, package; if no crash/leak, keep next_action=modify only with the new artifact and changed mutation rationale; if blocked, write the typed blocker.\n")
	b.WriteString("- Reject generic CVE triage, breadth mutation batches, same-process proof, SIP-off-only proof, and return-code-only proof.\n")
	return b.String()
}

func singleLineForMutationPlan(value string, limit int) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if limit > 0 && len(value) > limit {
		return value[:limit] + "..."
	}
	return value
}

type appleCVEVariantTriageAnalysis struct {
	LeadCount    int
	TargetBinary string
	ChangedLeaf  string
	// CandidateLeaves is every changed function of the chosen kext in artifact order
	// ("<kext>:<function>"); ChangedLeaf is its first element. Kernel FUNC-DIFF evidence only.
	CandidateLeaves []string
	LeadType        string
	TargetImages    []string
	Markers         map[string]string
	SourceSHA256    string
	TargetTriggered bool
	ReadyForReach   bool
	ReadinessReason string
}

func executeAppleCVEVariantTriageIntent(ctx context.Context, store *intelligence.AppleCVEStore, intent *appleCVEVariantTriageIntent, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	if intent == nil {
		return yieldExecuteResult{}, errors.New("nil apple-cve-variant-triage intent")
	}
	result := yieldExecuteResult{
		Kind:     "apple-cve-variant-triage",
		LeadKey:  intent.LeadKey,
		Artifact: intent.TriageArtifact,
		Status:   intelligence.AppleCVESubstatusNeedsReach,
	}
	if strings.TrimSpace(intent.SourceEvidence) == "" {
		return result, errors.New("variant-triage intent has no source evidence")
	}
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      intent.LeadKey,
		TargetImages: append([]string(nil), intent.TargetImages...),
	}
	if store != nil {
		var err error
		row, err = appleCVEFindLeadRow(ctx, store, intent.LeadKey)
		if err != nil {
			return result, err
		}
	}
	var source []byte
	if strings.EqualFold(strings.TrimSpace(intent.SourceEvidence), appleCVEVariantTriageInlineEvidenceRef) {
		if strings.TrimSpace(row.DiffEvidence) == "" {
			return result, errors.New("variant-triage inline source evidence requires row diff_evidence")
		}
		source = []byte(row.DiffEvidence)
	} else {
		var err error
		source, err = os.ReadFile(intent.SourceEvidence)
		if err != nil {
			return result, fmt.Errorf("read variant-triage source evidence: %w", err)
		}
	}
	maxBytes := intent.MaxEvidenceBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	if len(source) == 0 {
		return result, fmt.Errorf("variant-triage source evidence is empty: %s", intent.SourceEvidence)
	}
	if len(source) > maxBytes {
		return result, fmt.Errorf("variant-triage source evidence exceeds %d bytes: %s", maxBytes, intent.SourceEvidence)
	}
	analysis := analyzeAppleCVEVariantTriageEvidence(row, intent, source)
	result.LeadCount = analysis.LeadCount
	if !analysis.ReadyForReach {
		return result, fmt.Errorf("variant-triage evidence lacks structured changed leaf or reach markers: %s", analysis.ReadinessReason)
	}
	if dryRun {
		return result, nil
	}
	if strings.TrimSpace(intent.TriageArtifact) == "" {
		return result, errors.New("variant-triage intent has no triage artifact path")
	}
	if err := os.MkdirAll(filepath.Dir(intent.TriageArtifact), 0o755); err != nil {
		return result, err
	}
	body := renderAppleCVEVariantTriageArtifact(row, intent, analysis)
	if err := os.WriteFile(intent.TriageArtifact, []byte(body), 0o644); err != nil {
		return result, err
	}
	if store == nil {
		if analysis.TargetTriggered {
			if err := recordAppleCVEVariantTriageMutationObservation(row, intent, analysis, sha256HexBytes([]byte(body))); err != nil {
				return result, err
			}
			result.Status = "mutation-required"
		}
		return result, nil
	}
	targets := uniqueNonEmptyStrings(append(append([]string(nil), intent.TargetImages...), analysis.TargetImages...))
	if len(targets) == 0 {
		targets = preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	}
	if len(targets) == 0 {
		return result, errors.New("variant-triage cannot mark needs-reach without target images")
	}
	var override appleCVEMarkStatusContextOverride
	if !analysis.TargetTriggered {
		override = appleCVEMarkStatusContextOverride{
			Substatus: intelligence.AppleCVESubstatusNeedsReach,
			Reason:    firstNonEmpty([]string{strings.TrimSpace(intent.StatusReason), analysis.ReadinessReason}, "variant diff leaf attributed; runtime reachability unresolved"),
		}
	}
	mark, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, intent.LeadKey, "diffed", appleCVEVariantTriageMarkEvidence(intent, row), override, "", targets...)
	if err != nil {
		return result, err
	}
	result.Marked = true
	result.Status = mark.Status
	if analysis.TargetTriggered {
		if err := recordAppleCVEVariantTriageMutationObservation(row, intent, analysis, sha256HexBytes([]byte(body))); err != nil {
			return result, err
		}
		result.Status = "mutation-required"
	}
	return result, nil
}

// appleCVEVariantTriageMarkEvidence is the evidence the triage step cites when it re-marks a row
// diffed/needs-reach: the rendered triage index FIRST (primary artifact), then the source diff
// evidence it was derived from. Diff certification reads every cited path, and the index never
// carries the diff body, so citing the index alone refused every com.apple.kernel row on the
// XNU-core requirement its diff already met (live 2026-12-13: CVE-2026-43809/43810/43814). Citing
// the source keeps every certification gate (XNU-core, sidecar admission, stale differ) judging
// the real diff; it cannot launder a diff that fails them.
func appleCVEVariantTriageMarkEvidence(intent *appleCVEVariantTriageIntent, row intelligence.AppleCVEMatrixRow) string {
	parts := []string{strings.TrimSpace(intent.TriageArtifact)}
	src := strings.TrimSpace(row.DiffEvidence)
	if ref := strings.TrimSpace(intent.SourceEvidence); ref != "" && !strings.EqualFold(ref, appleCVEVariantTriageInlineEvidenceRef) && !strings.Contains(src, ref) {
		src = strings.TrimSpace(ref + " " + src)
	}
	if src != "" && src != parts[0] {
		parts = append(parts, src)
	}
	return strings.Join(parts, " ")
}

func analyzeAppleCVEVariantTriageEvidence(row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantTriageIntent, source []byte) appleCVEVariantTriageAnalysis {
	sum := sha256.Sum256(source)
	text := string(source)
	analysis := appleCVEVariantTriageAnalysis{
		Markers:      appleCVEVariantTriageMarkers(strings.Join([]string{row.DiffEvidence, text}, "\n")),
		SourceSHA256: hex.EncodeToString(sum[:]),
		TargetImages: append([]string(nil), intent.TargetImages...),
	}
	if len(analysis.TargetImages) == 0 {
		analysis.TargetImages = preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	}
	for _, key := range []string{"target_images", "target_image", "image", "target_binary", "mapped_binary"} {
		if v := strings.TrimSpace(analysis.Markers[key]); v != "" {
			analysis.TargetImages = append(analysis.TargetImages, parseAppleCVETargetImagesFlag(v)...)
		}
	}
	if leaf := strings.TrimSpace(firstNonEmpty([]string{analysis.Markers["changed_leaf"], analysis.Markers["candidate_changed_leaf"], analysis.Markers["leaf"], analysis.Markers["target_function"]}, "")); leaf != "" {
		analysis.ChangedLeaf = leaf
	}
	if binary := strings.TrimSpace(firstNonEmpty([]string{analysis.Markers["target_binary"], analysis.Markers["mapped_binary"], analysis.Markers["image"]}, "")); binary != "" {
		analysis.TargetBinary = binary
		analysis.TargetImages = append(analysis.TargetImages, binary)
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(intent.SourceEvidence)), ".json") {
		applyAppleCVEVariantTriageJSON(&analysis, source)
	}
	analysis.TargetImages = preferredAppleCVEConcreteTargetsForComponent(uniqueNonEmptyStrings(analysis.TargetImages), row.Component)
	if analysis.ChangedLeaf == "" {
		applyAppleCVEKernelFuncDiffLeaf(&analysis, row, intent)
	}
	reachMarker := strings.TrimSpace(firstNonEmpty([]string{analysis.Markers["target_trigger_sent"], analysis.Markers["target_trigger"]}, ""))
	failureClass := strings.TrimSpace(analysis.Markers["failure_class"])
	analysis.TargetTriggered = appleCVEVariantTriageTriggerTruthy(reachMarker)
	switch {
	case analysis.TargetTriggered:
		analysis.ReadyForReach = true
		analysis.ReadinessReason = "structured TARGET_TRIGGER_SENT=true marker present"
	case analysis.ChangedLeaf != "":
		analysis.ReadyForReach = true
		if analysis.ReadinessReason == "" {
			analysis.ReadinessReason = "structured changed leaf present"
		}
	case reachMarker != "":
		analysis.ReadyForReach = true
		analysis.ReadinessReason = "structured TARGET_TRIGGER_SENT marker present"
	case failureClass != "":
		analysis.ReadyForReach = true
		analysis.ReadinessReason = "structured failure_class marker present"
	default:
		analysis.ReadinessReason = "no changed_leaf, TARGET_TRIGGER_SENT, or failure_class marker"
	}
	return analysis
}

// applyAppleCVEKernelFuncDiffLeaf derives the changed leaf of a kernel row from the variant-kernel
// FUNC-DIFF artifact the evidence points at (the artifact lists, per kext, exactly the changed
// functions). The first target kext, in target order, with semantic>0 and at least one function
// wins. It reuses appleCVEParseKernelFuncDiff through the per-file memo; DSC/JSON evidence never
// parses as a kernel artifact and is left untouched.
func applyAppleCVEKernelFuncDiffLeaf(analysis *appleCVEVariantTriageAnalysis, row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantTriageIntent) {
	ref := strings.TrimSpace(intent.SourceEvidence)
	if ref == "" || ref == appleCVEVariantTriageInlineEvidenceRef {
		return
	}
	sections, ok := appleCVEKernelFuncDiffForPath(appleCVEResolveEvidenceRef(ref, row.LeadKey))
	if !ok {
		return
	}
	for _, kext := range analysis.TargetImages {
		section := sections[kext]
		if section == nil || section.Semantic <= 0 || len(section.Functions) == 0 {
			continue
		}
		for _, fn := range section.Functions {
			analysis.CandidateLeaves = append(analysis.CandidateLeaves, kext+":"+fn)
		}
		analysis.ChangedLeaf = analysis.CandidateLeaves[0]
		reason := fmt.Sprintf("kernel FUNC-DIFF %s reports semantic=%d (%d changed functions) for %s", filepath.ToSlash(ref), section.Semantic, len(section.Functions), kext)
		if section.CodegenContaminated {
			reason += "; section is codegen-contaminated"
		}
		analysis.ReadinessReason = reason
		return
	}
}

func appleCVEVariantTriageTriggerTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "sent":
		return true
	default:
		return false
	}
}

func applyAppleCVEVariantTriageJSON(analysis *appleCVEVariantTriageAnalysis, raw []byte) {
	if analysis == nil {
		return
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		var single map[string]any
		if err := json.Unmarshal(raw, &single); err != nil || len(single) == 0 {
			return
		}
		rows = []map[string]any{single}
	}
	analysis.LeadCount = len(rows)
	for _, row := range rows {
		if analysis.TargetBinary == "" {
			analysis.TargetBinary = firstNonEmpty([]string{
				appleCVEVariantDiffString(row["target_binary"]),
				appleCVEVariantDiffString(row["mapped_binary"]),
			}, "")
		}
		if analysis.ChangedLeaf == "" {
			for _, key := range []string{"changed_leaf", "target_function", "changed_function", "sibling_function"} {
				value := appleCVEVariantDiffString(row[key])
				if value != "" && !appleCVEVariantDiffPlaceholderFunction(value) {
					analysis.ChangedLeaf = value
					break
				}
			}
		}
		if analysis.LeadType == "" {
			analysis.LeadType = appleCVEVariantDiffString(row["lead_type"])
		}
		for _, key := range []string{"target_trigger_sent", "target_trigger", "failure_class", "failure_subtype", "next_action", "gate0_artifact", "source_rev", "actual_source_rev", "target_build", "current_target_build"} {
			if strings.TrimSpace(analysis.Markers[key]) == "" {
				if value := appleCVEVariantDiffString(row[key]); value != "" {
					analysis.Markers[key] = value
				}
			}
		}
		if analysis.TargetBinary != "" && analysis.ChangedLeaf != "" {
			break
		}
	}
	if analysis.TargetBinary != "" {
		analysis.TargetImages = append(analysis.TargetImages, analysis.TargetBinary)
	}
}

func appleCVEVariantTriageMarkers(text string) map[string]string {
	out := map[string]string{}
	knownColonKeys := map[string]bool{
		"actual_source_rev":      true,
		"current_target_build":   true,
		"source_rev":             true,
		"target_build":           true,
		"target_images":          true,
		"target_image":           true,
		"target_binary":          true,
		"mapped_binary":          true,
		"changed_leaf":           true,
		"candidate_changed_leaf": true,
		"target_function":        true,
		"leaf":                   true,
		"target_trigger_sent":    true,
		"target_trigger":         true,
		"failure_class":          true,
		"failure_subtype":        true,
		"next_action":            true,
		"gate0_artifact":         true,
		"image":                  true,
	}
	add := func(token string) {
		token = strings.TrimSpace(token)
		token = strings.Trim(token, "`'\"[](),;")
		if token == "" {
			return
		}
		key, value, ok := strings.Cut(token, "=")
		if !ok {
			key, value, ok = strings.Cut(token, ":")
			if ok && !knownColonKeys[normalizeAppleCVEVariantTriageMarkerKey(key)] {
				return
			}
		}
		if !ok {
			return
		}
		key = normalizeAppleCVEVariantTriageMarkerKey(key)
		value = strings.Trim(strings.TrimSpace(value), "`'\"[](),;")
		if key == "" || value == "" {
			return
		}
		if !knownColonKeys[key] && !strings.Contains(key, "sha256") {
			return
		}
		out[key] = value
	}
	for _, line := range strings.Split(text, "\n") {
		add(line)
		rest := line
		for {
			start := strings.Index(rest, "`")
			if start < 0 {
				break
			}
			rest = rest[start+1:]
			end := strings.Index(rest, "`")
			if end < 0 {
				break
			}
			add(rest[:end])
			rest = rest[end+1:]
		}
		fieldText := strings.NewReplacer("(", " ", ")", " ", ",", " ", ";", " ").Replace(line)
		for _, field := range strings.Fields(fieldText) {
			if strings.Contains(field, "=") {
				add(field)
			}
		}
	}
	return out
}

func normalizeAppleCVEVariantTriageMarkerKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.TrimLeft(key, "-* ")
	key = strings.Join(strings.Fields(key), "_")
	key = strings.ReplaceAll(key, "-", "_")
	return key
}

func renderAppleCVEVariantTriageArtifact(row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantTriageIntent, analysis appleCVEVariantTriageAnalysis) string {
	var b strings.Builder
	sourceRev := firstNonEmpty([]string{analysis.Markers["source_rev"], currentGitHead()}, "UNKNOWN")
	targetBuild := firstNonEmpty([]string{analysis.Markers["target_build"], analysis.Markers["current_target_build"], hostOSForYieldNext().Build}, "UNKNOWN")
	fmt.Fprintf(&b, "# APPLEWORM Apple CVE Variant Triage Index\n\n")
	fmt.Fprintf(&b, "APPLEWORM_PASS_PROVENANCE\n")
	fmt.Fprintf(&b, "lead: %s\n", intent.LeadKey)
	fmt.Fprintf(&b, "source_root: %s\n", intent.SourceEvidence)
	fmt.Fprintf(&b, "source_rev: %s\n", sourceRev)
	if actual := strings.TrimSpace(analysis.Markers["actual_source_rev"]); actual != "" && actual != sourceRev {
		fmt.Fprintf(&b, "actual_source_rev: %s\n", actual)
	}
	fmt.Fprintf(&b, "target_build: %s\n", targetBuild)
	fmt.Fprintf(&b, "boundary: variant-diff artifact -> runtime reach planning\n")
	fmt.Fprintf(&b, "victim: HOLD until runtime reach proves distinct Apple victim\n")
	fmt.Fprintf(&b, "input_sha256: %s\n", analysis.SourceSHA256)
	fmt.Fprintf(&b, "artifact_sha256: PENDING\n")
	fmt.Fprintf(&b, "mode: current\n\n")
	fmt.Fprintf(&b, "CVE_ID: %s\n", row.CVEID)
	fmt.Fprintf(&b, "PRODUCT: %s\n", row.Product)
	fmt.Fprintf(&b, "VERSION: %s\n", row.Version)
	fmt.Fprintf(&b, "COMPONENT: %s\n", row.Component)
	fmt.Fprintf(&b, "TARGET_IMAGES: %s\n", strings.Join(analysis.TargetImages, ","))
	fmt.Fprintf(&b, "SOURCE_EVIDENCE: %s\n", intent.SourceEvidence)
	fmt.Fprintf(&b, "SOURCE_SHA256: %s\n", analysis.SourceSHA256)
	if analysis.TargetBinary != "" {
		fmt.Fprintf(&b, "TARGET_BINARY: %s\n", analysis.TargetBinary)
	}
	if analysis.ChangedLeaf != "" {
		fmt.Fprintf(&b, "CHANGED_LEAF: %s\n", analysis.ChangedLeaf)
	}
	for _, leaf := range analysis.CandidateLeaves {
		fmt.Fprintf(&b, "CANDIDATE_LEAF: %s\n", leaf)
	}
	if analysis.LeadType != "" {
		fmt.Fprintf(&b, "LEAD_TYPE: %s\n", analysis.LeadType)
	}
	if analysis.LeadCount > 0 {
		fmt.Fprintf(&b, "LEAD_COUNT: %d\n", analysis.LeadCount)
	}
	for _, key := range []string{"target_trigger_sent", "failure_class", "failure_subtype", "next_action", "gate0_artifact"} {
		if value := strings.TrimSpace(analysis.Markers[key]); value != "" {
			fmt.Fprintf(&b, "%s: %s\n", strings.ToUpper(key), value)
		}
	}
	fmt.Fprintf(&b, "TRIAGE_STATE: %s\n", appleCVEVariantTriageState(analysis))
	fmt.Fprintf(&b, "TRIAGE_REASON: %s\n\n", analysis.ReadinessReason)
	if analysis.TargetTriggered {
		fmt.Fprintf(&b, "Next action: derive exactly one structure-preserving mutation from this triggered runtime artifact and run it through SIP-on verify-vm. Do not re-run generic CVE triage.\n")
	} else {
		fmt.Fprintf(&b, "Next action: enumerate current-build runtime entrypoints to the attributed leaf or preserve the typed blocker if TARGET_TRIGGER_SENT remains false. Do not package from this index alone.\n")
	}
	return b.String()
}

func appleCVEVariantTriageState(analysis appleCVEVariantTriageAnalysis) string {
	if analysis.TargetTriggered {
		return "mutation-required"
	}
	return intelligence.AppleCVESubstatusNeedsReach
}

func recordAppleCVEVariantTriageMutationObservation(row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantTriageIntent, analysis appleCVEVariantTriageAnalysis, artifactSHA string) error {
	if intent == nil {
		return errors.New("nil apple-cve-variant-triage intent")
	}
	artifact := strings.TrimSpace(intent.TriageArtifact)
	if artifact == "" {
		return errors.New("variant-triage mutation observation has no artifact")
	}
	if appleCVEVariantTriageMutationObservationRecorded(intent.LeadKey, artifact, artifactSHA) {
		return nil
	}
	sourceRev := firstNonEmpty([]string{analysis.Markers["source_rev"], currentGitHead()}, "UNKNOWN")
	targetBuild := firstNonEmpty([]string{analysis.Markers["target_build"], analysis.Markers["current_target_build"], hostOSForYieldNext().Build}, "UNKNOWN")
	provenance := fmt.Sprintf("source_rev=%s;target_build=%s;input_sha256=%s;artifact_sha256=%s", sourceRev, targetBuild, analysis.SourceSHA256, artifactSHA)
	target := appleCVEVariantTriageMutationTarget(row, intent, analysis)
	action, err := learning.RecordFeedback(learning.FeedbackRecord{
		Kind:               "action",
		Lead:               strings.TrimSpace(intent.LeadKey),
		ActionType:         "verify",
		Boundary:           "current-build Apple victim boundary proven by triage TARGET_TRIGGER_SENT",
		Target:             target,
		Input:              "source_artifact=" + strings.TrimSpace(intent.SourceEvidence),
		CheapFilter:        "structured triage evidence contains TARGET_TRIGGER_SENT=true",
		Oracle:             "apple-cve-variant-triage",
		ExpectedArtifact:   artifact,
		StopRule:           "queue exactly one variant-mutation continuation or record typed blocker",
		ProgressMarker:     artifact,
		LoopKind:           "goal",
		LoopTrigger:        "lease",
		Provenance:         provenance,
		ReconcileAfterUnix: time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		return err
	}
	_, err = learning.RecordFeedback(learning.FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         strings.TrimSpace(intent.LeadKey),
		Outcome:      "parsed",
		OracleResult: "TARGET_TRIGGER_SENT=true; runtime reach complete; continue with one structure-preserving mutation",
		Artifact:     artifact,
		FailureClass: "none",
		NextAction:   "modify",
		MemoryWrite:  "./bin/appleworm-mem learn -key " + shellQuote(compactLeadKey(intent.LeadKey)+"-triage-triggered-mutation") + " -note " + shellQuote("TARGET_TRIGGER_SENT=true routed to variant-mutation"),
		Provenance:   provenance,
	})
	return err
}

func appleCVEVariantTriageMutationTarget(row intelligence.AppleCVEMatrixRow, intent *appleCVEVariantTriageIntent, analysis appleCVEVariantTriageAnalysis) string {
	binary := strings.TrimSpace(analysis.TargetBinary)
	leaf := strings.TrimSpace(analysis.ChangedLeaf)
	if binary != "" && leaf != "" {
		return binary + ":" + leaf
	}
	return firstNonEmpty([]string{
		leaf,
		binary,
		strings.Join(analysis.TargetImages, ","),
		strings.TrimSpace(row.Component),
	}, strings.TrimSpace(intent.LeadKey))
}

func appleCVEVariantTriageMutationObservationRecorded(lead, artifact, artifactSHA string) bool {
	artifact = filepath.Clean(strings.TrimSpace(artifact))
	if artifact == "" || artifact == "." {
		return false
	}
	leadKeys := leadKeyAliasesForResourceGate(lead)
	for _, record := range feedbackRecordsForLeads(feedbackRecordsForYieldNext(0), leadKeysSlice(leadKeys)...) {
		if !leadKeys[strings.TrimSpace(record.Lead)] ||
			!strings.EqualFold(strings.TrimSpace(record.Kind), "observation") ||
			!strings.EqualFold(strings.TrimSpace(record.FailureClass), "none") ||
			!strings.EqualFold(strings.TrimSpace(record.NextAction), "modify") {
			continue
		}
		if filepath.Clean(strings.TrimSpace(record.Artifact)) == artifact {
			recordSHA := strings.TrimSpace(semicolonKeyValues(record.Provenance)["artifact_sha256"])
			if artifactSHA == "" || (recordSHA != "" && strings.EqualFold(recordSHA, artifactSHA)) {
				return true
			}
		}
	}
	return false
}

type variantDiffDeadlineOverrideKey struct{}

// withVariantDiffDeadlineOverride carries an out-of-cycle deadline into the
// variant-diff executor. A diff whose static tranche deadline is exhausted on
// every in-cycle run is handed to scripts/variant-over-cap-drain.sh; without a
// wider executor deadline the drain would hit the identical internal timeout.
func withVariantDiffDeadlineOverride(ctx context.Context, seconds int) context.Context {
	if seconds <= 0 {
		return ctx
	}
	return context.WithValue(ctx, variantDiffDeadlineOverrideKey{}, seconds)
}

// applyVariantDiffDeadlineOverride only widens: an override below the derived
// deadline is ignored so a caller can never shrink the objective budget.
func applyVariantDiffDeadlineOverride(ctx context.Context, intent *appleCVEVariantDiffIntent) {
	if ctx == nil || intent == nil {
		return
	}
	seconds, _ := ctx.Value(variantDiffDeadlineOverrideKey{}).(int)
	if seconds > intent.DeadlineSeconds {
		intent.DeadlineSeconds = seconds
	}
}
