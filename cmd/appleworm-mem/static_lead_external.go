package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

type wsolverImportSummary struct {
	ReportSHA256    string                `json:"report_sha256"`
	PreFilterSHA256 string                `json:"pre_filter_sha256,omitempty"`
	LLMSHA256       string                `json:"llm_sha256,omitempty"`
	DryRun          bool                  `json:"dry_run"`
	Imported        []learning.StaticLead `json:"imported,omitempty"`
	Skipped         []wsolverSkippedHit   `json:"skipped,omitempty"`
	WitnessCommands []string              `json:"witness_commands,omitempty"`
}

type wsolverSkippedHit struct {
	Function string `json:"function,omitempty"`
	Sink     string `json:"sink,omitempty"`
	Reason   string `json:"reason"`
}

type wsolverReport struct {
	Binary     string       `json:"binary"`
	Verdict    string       `json:"verdict"`
	Confidence string       `json:"confidence"`
	Jobs       []wsolverJob `json:"jobs"`
}

type wsolverJob struct {
	Solver     string           `json:"solver"`
	IR         string           `json:"ir"`
	Status     string           `json:"status"`
	Violations int              `json:"violations"`
	Hits       []map[string]any `json:"hits"`
}

type wsolverPreReport struct {
	Binary    string                        `json:"binary"`
	Functions map[string]wsolverPreFunction `json:"functions"`
}

type wsolverPreFunction struct {
	Name         string   `json:"name"`
	Sink         string   `json:"sink"`
	ArgIndex     int      `json:"arg_index"`
	Taint        string   `json:"taint"`
	ArgExpr      string   `json:"arg_expr"`
	TaintSources []string `json:"taint_sources"`
}

type wsolverLLMReport struct {
	Binary  string                    `json:"binary"`
	Model   string                    `json:"model"`
	Summary map[string]any            `json:"summary"`
	Hits    map[string]wsolverLLMHit  `json:"hits"`
	RawHits map[string]map[string]any `json:"-"`
}

type wsolverLLMHit struct {
	Verdict          string `json:"verdict"`
	Confidence       string `json:"confidence"`
	Reasoning        string `json:"reasoning"`
	LiftingArtifacts string `json:"lifting_artifacts"`
}

type externalWitnessMap map[string]externalWitnessSpec

type externalWitnessSpec struct {
	Format       string                 `json:"format"`
	Path         string                 `json:"path"`
	PreserveLead int                    `json:"preserve_lead"`
	Fields       []externalWitnessField `json:"fields"`
}

type externalWitnessField struct {
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	Endian string `json:"endian"`
	Signed bool   `json:"signed,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

type wsolverImportOptions struct {
	Source                  string
	SourceBuild             string
	TargetBuild             string
	ImagePath               string
	ImageSHA256             string
	BoundaryHypothesis      string
	RequiredRuntimeArtifact string
	DisasmArtifact          string
	RuleVersion             string
	BacktestID              string
	WitnessFormat           string
	WitnessBaseDir          string
	RewardCeilingUSD        int
	DryRun                  bool
}

type wsolverImportPaths struct {
	Report     string
	Pre        string
	LLM        string
	WitnessMap string
}

type staticLeadIngestDirOptions struct {
	Root                    string
	LedgerPath              string
	TargetBuild             string
	BoundaryHypothesis      string
	RequiredRuntimeArtifact string
	Limit                   int
	DryRun                  bool
}

type staticLeadIngestDirSummary struct {
	Root          string                         `json:"root"`
	Ledger        string                         `json:"ledger,omitempty"`
	DryRun        bool                           `json:"dry_run"`
	NoopReason    string                         `json:"noop_reason,omitempty"`
	Processed     int                            `json:"processed"`
	ImportedCount int                            `json:"imported_count"`
	SkippedCount  int                            `json:"skipped_count"`
	Bundles       []staticLeadIngestBundleResult `json:"bundles,omitempty"`
}

type staticLeadIngestBundleResult struct {
	Dir             string                `json:"dir"`
	Manifest        string                `json:"manifest,omitempty"`
	Report          string                `json:"report,omitempty"`
	Key             string                `json:"key,omitempty"`
	Status          string                `json:"status"`
	Reason          string                `json:"reason,omitempty"`
	ReportSHA256    string                `json:"report_sha256,omitempty"`
	ManifestSHA256  string                `json:"manifest_sha256,omitempty"`
	Imported        []learning.StaticLead `json:"imported,omitempty"`
	WsolverSkipped  []wsolverSkippedHit   `json:"wsolver_skipped,omitempty"`
	WitnessCommands []string              `json:"witness_commands,omitempty"`
}

type staticLeadIngestManifest struct {
	Kind                    string `json:"kind,omitempty"`
	Source                  string `json:"source,omitempty"`
	SourceBuild             string `json:"source_build,omitempty"`
	TargetBuild             string `json:"target_build,omitempty"`
	Image                   string `json:"image,omitempty"`
	ImagePath               string `json:"image_path,omitempty"`
	ImageSHA256             string `json:"image_sha256,omitempty"`
	Boundary                string `json:"boundary,omitempty"`
	BoundaryHypothesis      string `json:"boundary_hypothesis,omitempty"`
	RequiredRuntimeArtifact string `json:"required_runtime_artifact,omitempty"`
	DisasmArtifact          string `json:"disasm_artifact,omitempty"`
	RuleVersion             string `json:"rule_version,omitempty"`
	BacktestID              string `json:"backtest_id,omitempty"`
	Format                  string `json:"format,omitempty"`
	RewardCeilingUSD        int    `json:"reward_ceiling_usd,omitempty"`
	Report                  string `json:"report,omitempty"`
	Pre                     string `json:"pre,omitempty"`
	LLM                     string `json:"llm,omitempty"`
	WitnessMap              string `json:"witness_map,omitempty"`
}

type staticLeadIngestLedgerRow struct {
	Unix           int64    `json:"unix"`
	Key            string   `json:"key"`
	Dir            string   `json:"dir"`
	Manifest       string   `json:"manifest"`
	Report         string   `json:"report"`
	ReportSHA256   string   `json:"report_sha256"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Source         string   `json:"source,omitempty"`
	TargetBuild    string   `json:"target_build,omitempty"`
	ImportedIDs    []string `json:"imported_ids,omitempty"`
	Status         string   `json:"status"`
}

var staticLeadIngestManifestNames = []string{
	"static_lead_manifest.json",
	"appleworm_static_lead.json",
	"manifest.json",
}

func cmdStaticLeadIngestDir(args []string) {
	fs := flag.NewFlagSet("static-lead ingest-dir", flag.ExitOnError)
	defaultRoot := firstNonEmpty([]string{os.Getenv("APPLEWORM_STATIC_LEAD_INGEST_ROOT")}, "work/static-ingest")
	root := fs.String("root", defaultRoot, "directory of manifest-backed static analyzer bundles")
	ledger := fs.String("ledger", "", "dedupe ledger path; defaults to data/learning/static_lead_ingest.jsonl")
	targetBuild := fs.String("target-build", "", "override target build for all bundles")
	boundary := fs.String("boundary", "", "override real Apple consumer/boundary hypothesis")
	required := fs.String("required-runtime-artifact", "", "override Gate-0 artifact required before finding promotion")
	limit := fs.Int("n", 0, "maximum bundles to process; <=0 means all")
	dryRun := fs.Bool("dry-run", false, "parse and report without writing static_leads.jsonl or ingest ledger")
	asJSON := fs.Bool("json", false, "emit JSON summary")
	_ = fs.Parse(args)

	summary, err := staticLeadIngestDir(staticLeadIngestDirOptions{
		Root:                    *root,
		LedgerPath:              *ledger,
		TargetBuild:             *targetBuild,
		BoundaryHypothesis:      *boundary,
		RequiredRuntimeArtifact: *required,
		Limit:                   *limit,
		DryRun:                  *dryRun,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "static-lead ingest-dir:", err)
		os.Exit(1)
	}
	if *asJSON {
		emitJSON(summary)
		return
	}
	if summary.NoopReason != "" {
		fmt.Printf("static-lead ingest-dir: %s\n", summary.NoopReason)
		return
	}
	fmt.Printf("static-lead ingest-dir: processed=%d imported=%d skipped=%d ledger=%s\n",
		summary.Processed, summary.ImportedCount, summary.SkippedCount, summary.Ledger)
	for _, bundle := range summary.Bundles {
		fmt.Printf("%s: %s imported=%d skipped=%d %s\n",
			bundle.Dir,
			bundle.Status,
			len(bundle.Imported),
			len(bundle.WsolverSkipped),
			bundle.Reason,
		)
	}
}

func cmdStaticLeadImportWsolver(args []string) {
	fs := flag.NewFlagSet("static-lead import-wsolver", flag.ExitOnError)
	reportPath := fs.String("report", "", "wsolver_report.json path; '-' reads stdin")
	prePath := fs.String("pre", "", "optional ghidra_pre.json / wir_filter prefilter path")
	llmPath := fs.String("llm", "", "optional llm_triage.json path")
	witnessMapPath := fs.String("witness-map", "", "optional JSON map from function name to witness fields")
	source := fs.String("source", "wsolver", "static analyzer source label")
	sourceBuild := fs.String("source-build", "", "exact source/build identity for analyzed bytes; defaults to report sha256")
	targetBuild := fs.String("target-build", "", "runtime target build that must replay this lead")
	imagePath := fs.String("image", "", "override target image path")
	imageSHA := fs.String("image-sha256", "", "sha256 of target image bytes")
	boundary := fs.String("boundary", "", "real Apple consumer/boundary hypothesis")
	required := fs.String("required-runtime-artifact", "", "Gate-0 artifact required before this can become a finding")
	disasmArtifact := fs.String("disasm-artifact", "", "optional disassembly/lifted-IR artifact path")
	ruleVersion := fs.String("rule-version", "wsolver-import/v1", "import rule version")
	backtestID := fs.String("backtest-id", "", "known-finding backtest/calibration id for this static rule")
	witnessFormat := fs.String("format", "", "default appleworm-fuzz format for witness commands")
	reward := fs.Int("reward-ceiling", 0, "estimated reward ceiling in USD")
	dryRun := fs.Bool("dry-run", false, "print converted leads without writing static_leads.jsonl")
	asJSON := fs.Bool("json", false, "emit JSON summary")
	_ = fs.Parse(args)

	if strings.TrimSpace(*reportPath) == "" {
		fmt.Fprintln(os.Stderr, "static-lead import-wsolver: -report required")
		os.Exit(2)
	}
	if strings.TrimSpace(*targetBuild) == "" {
		fmt.Fprintln(os.Stderr, "static-lead import-wsolver: -target-build required")
		os.Exit(2)
	}
	if strings.TrimSpace(*required) == "" {
		fmt.Fprintln(os.Stderr, "static-lead import-wsolver: -required-runtime-artifact required")
		os.Exit(2)
	}
	opts := wsolverImportOptions{
		Source:                  *source,
		SourceBuild:             *sourceBuild,
		TargetBuild:             *targetBuild,
		ImagePath:               *imagePath,
		ImageSHA256:             *imageSHA,
		BoundaryHypothesis:      *boundary,
		RequiredRuntimeArtifact: *required,
		DisasmArtifact:          *disasmArtifact,
		RuleVersion:             *ruleVersion,
		BacktestID:              firstNonEmpty([]string{*backtestID}, "wsolver-known-finding:"+*ruleVersion),
		WitnessFormat:           *witnessFormat,
		RewardCeilingUSD:        *reward,
		DryRun:                  *dryRun,
	}

	summary, err := importWsolverStaticLeads(wsolverImportPaths{
		Report:     *reportPath,
		Pre:        *prePath,
		LLM:        *llmPath,
		WitnessMap: *witnessMapPath,
	}, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static-lead import-wsolver:", err)
		os.Exit(1)
	}
	if *asJSON {
		emitJSON(summary)
		return
	}
	for _, lead := range summary.Imported {
		if *dryRun {
			fmt.Printf("would import %s\n", lead.ID)
		} else {
			fmt.Printf("imported %s\n", lead.ID)
		}
	}
	for _, skip := range summary.Skipped {
		fmt.Printf("skipped %s %s: %s\n", skip.Function, skip.Sink, skip.Reason)
	}
	for _, cmd := range summary.WitnessCommands {
		fmt.Printf("witness: %s\n", cmd)
	}
}

func importWsolverStaticLeads(paths wsolverImportPaths, opts wsolverImportOptions) (wsolverImportSummary, error) {
	if strings.TrimSpace(paths.Report) == "" {
		return wsolverImportSummary{}, fmt.Errorf("-report required")
	}
	reportBytes, err := readBytesFromPath(paths.Report)
	if err != nil {
		return wsolverImportSummary{}, err
	}
	var report wsolverReport
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		return wsolverImportSummary{}, fmt.Errorf("decode report: %w", err)
	}
	reportSHA := sha256Hex(reportBytes)

	var pre wsolverPreReport
	var preSHA string
	if strings.TrimSpace(paths.Pre) != "" {
		preBytes, err := os.ReadFile(paths.Pre)
		if err != nil {
			return wsolverImportSummary{}, err
		}
		if err := json.Unmarshal(preBytes, &pre); err != nil {
			return wsolverImportSummary{}, fmt.Errorf("decode prefilter: %w", err)
		}
		preSHA = sha256Hex(preBytes)
	}

	var llm wsolverLLMReport
	var llmSHA string
	if strings.TrimSpace(paths.LLM) != "" {
		llmBytes, err := os.ReadFile(paths.LLM)
		if err != nil {
			return wsolverImportSummary{}, err
		}
		if err := json.Unmarshal(llmBytes, &llm); err != nil {
			return wsolverImportSummary{}, fmt.Errorf("decode llm triage: %w", err)
		}
		llmSHA = sha256Hex(llmBytes)
	}

	var witnessMap externalWitnessMap
	if strings.TrimSpace(paths.WitnessMap) != "" {
		witnessBytes, err := os.ReadFile(paths.WitnessMap)
		if err != nil {
			return wsolverImportSummary{}, err
		}
		if err := json.Unmarshal(witnessBytes, &witnessMap); err != nil {
			return wsolverImportSummary{}, fmt.Errorf("decode witness map: %w", err)
		}
		witnessMap = normalizeExternalWitnessPaths(witnessMap, opts.WitnessBaseDir)
	}

	opts.ImagePath = firstNonEmpty([]string{opts.ImagePath, report.Binary}, "")
	opts.ImageSHA256 = strings.ToLower(strings.TrimSpace(opts.ImageSHA256))
	if opts.ImageSHA256 == "" && opts.ImagePath != "" {
		if got, ok := sha256FileIfReadable(opts.ImagePath); ok {
			opts.ImageSHA256 = got
		}
	}
	opts.SourceBuild = strings.TrimSpace(opts.SourceBuild)
	if opts.SourceBuild == "" {
		opts.SourceBuild = "sha256:" + reportSHA
	}

	leads, skipped := staticLeadsFromWsolver(report, pre, llm, witnessMap, opts, reportSHA, preSHA, llmSHA)
	summary := wsolverImportSummary{
		ReportSHA256:    reportSHA,
		PreFilterSHA256: preSHA,
		LLMSHA256:       llmSHA,
		DryRun:          opts.DryRun,
		Skipped:         skipped,
	}
	for _, lead := range leads {
		row := lead
		if !opts.DryRun {
			var err error
			row, err = learning.ImportStaticLead(lead)
			if err != nil {
				return wsolverImportSummary{}, err
			}
		}
		summary.Imported = append(summary.Imported, row)
		if cmd := staticLeadWitnessCommandTemplate(row); cmd != "" {
			summary.WitnessCommands = append(summary.WitnessCommands, cmd)
		}
	}
	return summary, nil
}

func staticLeadIngestDir(opts staticLeadIngestDirOptions) (staticLeadIngestDirSummary, error) {
	root := strings.TrimSpace(opts.Root)
	if root == "" {
		root = "work/static-ingest"
	}
	ledgerPath := staticLeadIngestLedgerPath(opts.LedgerPath)
	summary := staticLeadIngestDirSummary{
		Root:   root,
		Ledger: ledgerPath,
		DryRun: opts.DryRun,
	}
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			summary.NoopReason = "root missing"
			return summary, nil
		}
		return summary, err
	}
	dirs, err := staticLeadIngestBundleDirs(root, opts.Limit)
	if err != nil {
		return summary, err
	}
	if len(dirs) == 0 {
		summary.NoopReason = "no manifest-backed static analyzer bundles"
		return summary, nil
	}
	ingested, err := staticLeadIngestLedgerKeys(ledgerPath)
	if err != nil {
		return summary, err
	}
	for _, dir := range dirs {
		manifestPath := staticLeadManifestPath(dir)
		result, row, err := staticLeadIngestBundle(dir, manifestPath, opts, ingested)
		if err != nil {
			return summary, err
		}
		summary.Processed++
		summary.ImportedCount += len(result.Imported)
		if result.Status != "imported" {
			summary.SkippedCount++
		}
		summary.SkippedCount += len(result.WsolverSkipped)
		summary.Bundles = append(summary.Bundles, result)
		if row != nil && !opts.DryRun {
			if err := appendStaticLeadIngestLedgerRow(ledgerPath, *row); err != nil {
				return summary, err
			}
			ingested[row.Key] = true
		}
	}
	return summary, nil
}

func staticLeadIngestBundleDirs(root string, limit int) ([]string, error) {
	seen := map[string]bool{}
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if staticLeadManifestPath(path) == "" {
			return nil
		}
		clean := filepath.Clean(path)
		if !seen[clean] {
			seen[clean] = true
			dirs = append(dirs, clean)
		}
		if clean != filepath.Clean(root) {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	if limit > 0 && len(dirs) > limit {
		dirs = dirs[:limit]
	}
	return dirs, nil
}

func staticLeadManifestPath(dir string) string {
	for _, name := range staticLeadIngestManifestNames {
		path := filepath.Join(dir, name)
		st, err := os.Stat(path)
		if err == nil && !st.IsDir() {
			return path
		}
	}
	return ""
}

func staticLeadIngestBundle(dir, manifestPath string, opts staticLeadIngestDirOptions, ingested map[string]bool) (staticLeadIngestBundleResult, *staticLeadIngestLedgerRow, error) {
	result := staticLeadIngestBundleResult{
		Dir:      dir,
		Manifest: manifestPath,
		Status:   "skipped",
	}
	if strings.TrimSpace(manifestPath) == "" {
		result.Reason = "missing static lead manifest"
		return result, nil, nil
	}
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		result.Reason = err.Error()
		return result, nil, nil
	}
	manifestSHA := sha256Hex(manifestBytes)
	result.ManifestSHA256 = manifestSHA
	var manifest staticLeadIngestManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		result.Reason = "decode manifest: " + err.Error()
		return result, nil, nil
	}
	kind := strings.ToLower(strings.TrimSpace(manifest.Kind))
	if kind == "" {
		kind = "wsolver"
	}
	if kind != "wsolver" {
		result.Reason = "unsupported manifest kind " + kind
		return result, nil, nil
	}
	reportPath := bundlePathOrDefault(dir, manifest.Report, "wsolver_report.json")
	result.Report = reportPath
	if reportPath == "" {
		result.Reason = "missing wsolver_report.json"
		return result, nil, nil
	}
	reportBytes, err := os.ReadFile(reportPath)
	if err != nil {
		result.Reason = "read report: " + err.Error()
		return result, nil, nil
	}
	reportSHA := sha256Hex(reportBytes)
	result.ReportSHA256 = reportSHA
	key := "wsolver:" + combinedSHA256(reportSHA, manifestSHA, "static-lead-ingest/v1")
	result.Key = key
	if ingested[key] {
		result.Status = "skipped"
		result.Reason = "already ingested"
		return result, nil, nil
	}

	targetBuild := firstNonEmpty([]string{opts.TargetBuild, manifest.TargetBuild}, "")
	boundary := firstNonEmpty([]string{opts.BoundaryHypothesis, manifest.BoundaryHypothesis, manifest.Boundary}, "")
	required := firstNonEmpty([]string{opts.RequiredRuntimeArtifact, manifest.RequiredRuntimeArtifact}, "")
	var missing []string
	if targetBuild == "" {
		missing = append(missing, "target_build")
	}
	if boundary == "" {
		missing = append(missing, "boundary")
	}
	if required == "" {
		missing = append(missing, "required_runtime_artifact")
	}
	if len(missing) > 0 {
		result.Reason = "manifest missing " + strings.Join(missing, ",")
		return result, nil, nil
	}

	disasmArtifact := strings.TrimSpace(manifest.DisasmArtifact)
	if disasmArtifact != "" {
		disasmArtifact = bundlePath(dir, disasmArtifact)
	}
	importSummary, err := importWsolverStaticLeads(wsolverImportPaths{
		Report:     reportPath,
		Pre:        optionalBundlePath(dir, manifest.Pre, "ghidra_pre.json"),
		LLM:        optionalBundlePath(dir, manifest.LLM, "llm_triage.json"),
		WitnessMap: optionalBundlePath(dir, manifest.WitnessMap, "witness.json"),
	}, wsolverImportOptions{
		Source:                  firstNonEmpty([]string{manifest.Source}, "wsolver"),
		SourceBuild:             manifest.SourceBuild,
		TargetBuild:             targetBuild,
		ImagePath:               firstNonEmpty([]string{manifest.ImagePath, manifest.Image}, ""),
		ImageSHA256:             manifest.ImageSHA256,
		BoundaryHypothesis:      boundary,
		RequiredRuntimeArtifact: required,
		DisasmArtifact:          disasmArtifact,
		RuleVersion:             firstNonEmpty([]string{manifest.RuleVersion}, "wsolver-import/v1"),
		BacktestID:              firstNonEmpty([]string{manifest.BacktestID}, "wsolver-known-finding:"+firstNonEmpty([]string{manifest.RuleVersion}, "wsolver-import/v1")),
		WitnessFormat:           manifest.Format,
		WitnessBaseDir:          dir,
		RewardCeilingUSD:        manifest.RewardCeilingUSD,
		DryRun:                  opts.DryRun,
	})
	if err != nil {
		result.Status = "error"
		result.Reason = err.Error()
		return result, nil, nil
	}
	result.Imported = importSummary.Imported
	result.WsolverSkipped = importSummary.Skipped
	result.WitnessCommands = importSummary.WitnessCommands
	if len(importSummary.Imported) > 0 {
		result.Status = "imported"
	} else {
		result.Status = "no-leads"
		result.Reason = "no unsafe unbounded hits"
	}
	row := &staticLeadIngestLedgerRow{
		Unix:           time.Now().Unix(),
		Key:            key,
		Dir:            dir,
		Manifest:       manifestPath,
		Report:         reportPath,
		ReportSHA256:   reportSHA,
		ManifestSHA256: manifestSHA,
		Source:         firstNonEmpty([]string{manifest.Source}, "wsolver"),
		TargetBuild:    targetBuild,
		ImportedIDs:    staticLeadIDs(importSummary.Imported),
		Status:         result.Status,
	}
	return result, row, nil
}

func staticLeadIngestLedgerPath(path string) string {
	path = strings.TrimSpace(path)
	if path != "" {
		return path
	}
	return filepath.Join(filepath.Dir(learning.StaticLeadFile()), "static_lead_ingest.jsonl")
}

func staticLeadIngestLedgerKeys(path string) (map[string]bool, error) {
	out := map[string]bool{}
	body, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row staticLeadIngestLedgerRow
		if json.Unmarshal([]byte(line), &row) == nil && row.Key != "" {
			out[row.Key] = true
		}
	}
	return out, nil
}

func appendStaticLeadIngestLedgerRow(path string, row staticLeadIngestLedgerRow) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(row)
}

func staticLeadIDs(leads []learning.StaticLead) []string {
	var ids []string
	for _, lead := range leads {
		if strings.TrimSpace(lead.ID) != "" {
			ids = append(ids, lead.ID)
		}
	}
	return ids
}

func staticLeadsFromWsolver(report wsolverReport, pre wsolverPreReport, llm wsolverLLMReport, witnesses externalWitnessMap, opts wsolverImportOptions, reportSHA, preSHA, llmSHA string) ([]learning.StaticLead, []wsolverSkippedHit) {
	var leads []learning.StaticLead
	var skipped []wsolverSkippedHit
	for _, job := range report.Jobs {
		for _, hit := range job.Hits {
			fn := firstNonEmpty([]string{stringField(hit, "func", "function", "name"), ""}, "")
			sink := firstNonEmpty([]string{stringField(hit, "sink"), pre.Functions[fn].Sink}, "")
			if fn == "" {
				skipped = append(skipped, wsolverSkippedHit{Sink: sink, Reason: "missing function name"})
				continue
			}
			if !wsolverHitUnsafe(job, hit) {
				skipped = append(skipped, wsolverSkippedHit{Function: fn, Sink: sink, Reason: "not unsafe"})
				continue
			}
			preFn := pre.Functions[fn]
			llmHit := llm.Hits[fn]
			if reason := wsolverFalsePositiveReason(hit, preFn, llmHit); reason != "" {
				skipped = append(skipped, wsolverSkippedHit{Function: fn, Sink: sink, Reason: reason})
				continue
			}
			wit := witnessForFunction(witnesses, fn)
			offsets := witnessOffsets(wit)
			if offsets == "" {
				offsets = stringField(hit, "trusted_field_offset", "witness_field_offset")
			}
			lead := learning.StaticLead{
				Source:                  opts.Source,
				SourceBuild:             opts.SourceBuild,
				TargetBuild:             opts.TargetBuild,
				ImagePath:               opts.ImagePath,
				ImageSHA256:             opts.ImageSHA256,
				Function:                fn,
				VAddr:                   vaddrFromWsolverFunction(fn, hit),
				RuleID:                  "wsolver-hit",
				RuleVersion:             opts.RuleVersion,
				BacktestID:              opts.BacktestID,
				PatternKind:             patternKindForSink(sink),
				TrustedField:            trustedFieldForWsolver(preFn, hit),
				TrustedFieldOffset:      offsets,
				MissingCheck:            missingCheckForWsolver(sink, preFn),
				Sink:                    sink,
				BoundaryHypothesis:      firstNonEmpty([]string{opts.BoundaryHypothesis}, "HOLD until a distinct Apple victim/consumer receives attacker input across a real boundary"),
				RequiredRuntimeArtifact: opts.RequiredRuntimeArtifact,
				DisasmArtifact:          firstNonEmpty([]string{opts.DisasmArtifact, job.IR}, ""),
				ProvenanceSHA256:        combinedSHA256(reportSHA, preSHA, llmSHA, opts.ImageSHA256, fn, sink),
				WitnessFormat:           firstNonEmpty([]string{wit.Format, opts.WitnessFormat}, ""),
				WitnessPath:             firstNonEmpty([]string{wit.Path, stringField(hit, "witness_path", "witness_file")}, ""),
				WitnessFieldLength:      witnessFieldLength(wit),
				WitnessFieldEndian:      witnessFieldEndian(wit),
				WitnessFieldHint:        witnessFieldHint(wit),
				WitnessPreserveLead:     wit.PreserveLead,
				Skill:                   "reachability-harness-generator",
				RewardCeilingUSD:        opts.RewardCeilingUSD,
				Status:                  "open",
				Notes:                   wsolverLeadNotes(report, job, hit, preFn, llmHit, reportSHA, preSHA, llmSHA),
			}
			leads = append(leads, lead)
		}
	}
	return leads, skipped
}

func wsolverHitUnsafe(job wsolverJob, hit map[string]any) bool {
	if strings.EqualFold(strings.TrimSpace(job.Status), "UNSAFE") {
		return true
	}
	if intField(hit, "violations") > 0 {
		return true
	}
	status := stringField(hit, "status", "verdict")
	return strings.EqualFold(status, "UNSAFE")
}

func wsolverFalsePositiveReason(hit map[string]any, pre wsolverPreFunction, llm wsolverLLMHit) string {
	for _, value := range []string{
		stringField(hit, "ghidra_verdict", "ghidra_taint"),
		pre.Taint,
		llm.Verdict,
		stringField(hit, "llm_verdict"),
	} {
		switch strings.ToUpper(strings.TrimSpace(value)) {
		case "FALSE_POSITIVE":
			return "triage false_positive"
		case "BOUNDED":
			return "bounded sink argument"
		}
	}
	return ""
}

func trustedFieldForWsolver(pre wsolverPreFunction, hit map[string]any) string {
	if field := stringField(hit, "trusted_field", "controlling_field"); field != "" {
		return field
	}
	if pre.ArgExpr != "" {
		return fmt.Sprintf("sink_arg_%d:%s", pre.ArgIndex, pre.ArgExpr)
	}
	if pre.ArgIndex >= 0 && pre.Sink != "" {
		return fmt.Sprintf("sink_arg_%d", pre.ArgIndex)
	}
	return "symbolic sink argument"
}

func missingCheckForWsolver(sink string, pre wsolverPreFunction) string {
	if pre.Taint != "" {
		return fmt.Sprintf("%s argument reaches %s with prefilter_taint=%s; verify caller bounds before mutation", trustedFieldForWsolver(pre, nil), firstNonEmpty([]string{sink}, "sink"), pre.Taint)
	}
	return fmt.Sprintf("trusted argument reaches %s without imported bounds proof; verify caller bounds before mutation", firstNonEmpty([]string{sink}, "sink"))
}

func wsolverLeadNotes(report wsolverReport, job wsolverJob, hit map[string]any, pre wsolverPreFunction, llm wsolverLLMHit, reportSHA, preSHA, llmSHA string) string {
	parts := []string{
		"external_analyzer=wsolver",
		"report_verdict=" + firstNonEmpty([]string{report.Verdict}, "unknown"),
		"report_confidence=" + firstNonEmpty([]string{report.Confidence}, "unknown"),
		"job_solver=" + firstNonEmpty([]string{job.Solver}, "unknown"),
		"job_status=" + firstNonEmpty([]string{job.Status}, "unknown"),
		"violations=" + strconv.Itoa(firstNonZero(intField(hit, "violations"), job.Violations)),
		"report_sha256=" + reportSHA,
	}
	if job.IR != "" {
		parts = append(parts, "ir="+job.IR)
	}
	if evidence := stringField(hit, "evidence", "evidence_path"); evidence != "" {
		parts = append(parts, "evidence="+evidence)
	}
	if pre.Sink != "" || pre.Taint != "" || pre.ArgExpr != "" {
		parts = append(parts, fmt.Sprintf("prefilter=sink:%s,arg:%d,taint:%s,expr:%s", pre.Sink, pre.ArgIndex, pre.Taint, pre.ArgExpr))
	}
	if len(pre.TaintSources) > 0 {
		parts = append(parts, "prefilter_sources="+strings.Join(pre.TaintSources, ","))
	}
	if llm.Verdict != "" {
		parts = append(parts, "llm_verdict="+llm.Verdict, "llm_confidence="+llm.Confidence)
		if llm.LiftingArtifacts != "" {
			parts = append(parts, "llm_lifting_artifacts="+llm.LiftingArtifacts)
		}
	}
	if preSHA != "" {
		parts = append(parts, "pre_sha256="+preSHA)
	}
	if llmSHA != "" {
		parts = append(parts, "llm_sha256="+llmSHA)
	}
	parts = append(parts, "gate0=HOLD_until_distinct_Apple_victim_runtime_artifact")
	return strings.Join(parts, "; ")
}

func patternKindForSink(sink string) string {
	s := strings.ToLower(strings.TrimSpace(sink))
	switch {
	case strings.Contains(s, "memcpy"), strings.Contains(s, "memmove"), strings.Contains(s, "copy"):
		return "trusted-length-index"
	case strings.Contains(s, "malloc"), strings.Contains(s, "calloc"), strings.Contains(s, "alloc"), strings.Contains(s, "realloc"):
		return "overflow-or-allocation-size-guard"
	case strings.Contains(s, "strcpy"), strings.Contains(s, "strcat"), strings.Contains(s, "sprintf"):
		return "unbounded-copy-or-format"
	case strings.Contains(s, "free"), strings.Contains(s, "release"):
		return "refcount-lifetime-window"
	default:
		return "external-analyzer-memory-corruption"
	}
}

func witnessForFunction(witnesses externalWitnessMap, fn string) externalWitnessSpec {
	if witnesses == nil {
		return externalWitnessSpec{}
	}
	if spec, ok := witnesses[fn]; ok {
		return spec
	}
	return witnesses["*"]
}

func witnessOffsets(spec externalWitnessSpec) string {
	var offsets []string
	for _, f := range spec.Fields {
		if f.Offset >= 0 {
			offsets = append(offsets, fmt.Sprintf("0x%x", f.Offset))
		}
	}
	return strings.Join(offsets, ",")
}

func witnessFieldLength(spec externalWitnessSpec) int {
	for _, f := range spec.Fields {
		if f.Length == 1 || f.Length == 2 || f.Length == 4 || f.Length == 8 {
			return f.Length
		}
	}
	return 0
}

func witnessFieldEndian(spec externalWitnessSpec) string {
	for _, f := range spec.Fields {
		if f.Endian == "be" {
			return "be"
		}
	}
	if len(spec.Fields) > 0 {
		return "le"
	}
	return ""
}

func witnessFieldHint(spec externalWitnessSpec) string {
	for _, f := range spec.Fields {
		if strings.TrimSpace(f.Hint) != "" {
			return strings.TrimSpace(f.Hint)
		}
	}
	if len(spec.Fields) > 0 {
		return "count"
	}
	return ""
}

func normalizeExternalWitnessPaths(witnesses externalWitnessMap, baseDir string) externalWitnessMap {
	baseDir = strings.TrimSpace(baseDir)
	if baseDir == "" || witnesses == nil {
		return witnesses
	}
	out := externalWitnessMap{}
	for key, spec := range witnesses {
		if spec.Path != "" && !filepath.IsAbs(spec.Path) {
			spec.Path = filepath.Join(baseDir, spec.Path)
		}
		out[key] = spec
	}
	return out
}

func bundlePathOrDefault(dir, explicit, defaultName string) string {
	if strings.TrimSpace(explicit) != "" {
		return bundlePath(dir, explicit)
	}
	candidate := filepath.Join(dir, defaultName)
	st, err := os.Stat(candidate)
	if err == nil && !st.IsDir() {
		return candidate
	}
	return ""
}

func optionalBundlePath(dir, explicit, defaultName string) string {
	if strings.TrimSpace(explicit) != "" {
		return bundlePath(dir, explicit)
	}
	candidate := filepath.Join(dir, defaultName)
	st, err := os.Stat(candidate)
	if err == nil && !st.IsDir() {
		return candidate
	}
	return ""
}

func bundlePath(dir, p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

func vaddrFromWsolverFunction(fn string, hit map[string]any) string {
	if v := stringField(hit, "vaddr", "address"); v != "" {
		return v
	}
	for _, prefix := range []string{"function_", "sub_"} {
		if strings.HasPrefix(fn, prefix) {
			raw := strings.TrimPrefix(fn, prefix)
			if _, err := strconv.ParseUint(raw, 16, 64); err == nil {
				return "0x" + raw
			}
		}
	}
	return ""
}

type arvoCalibrationRecord struct {
	Unix           int64    `json:"unix"`
	Source         string   `json:"source"`
	SourceRev      string   `json:"source_rev,omitempty"`
	LocalID        int      `json:"local_id"`
	Project        string   `json:"project,omitempty"`
	Repo           string   `json:"repo,omitempty"`
	Fix            string   `json:"fix,omitempty"`
	FixCommits     []string `json:"fix_commits,omitempty"`
	Fuzzer         string   `json:"fuzzer,omitempty"`
	Sanitizer      string   `json:"sanitizer,omitempty"`
	CrashType      string   `json:"crash_type,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	PrimitiveClass string   `json:"primitive_class,omitempty"`
	CrashState     []string `json:"crash_state,omitempty"`
	FuzzTarget     string   `json:"fuzz_target,omitempty"`
	ReproducerURL  string   `json:"reproducer_url,omitempty"`
	PatchPath      string   `json:"patch_path,omitempty"`
	PatchShape     string   `json:"patch_shape,omitempty"`
	MetaSHA256     string   `json:"meta_sha256"`
	PatchSHA256    string   `json:"patch_sha256,omitempty"`
	Provenance     string   `json:"provenance"`
	APPLEWORMUse        string   `json:"appleworm_use"`
}

type arvoMeta struct {
	Fix       string          `json:"fix"`
	Verify    string          `json:"verify"`
	LocalID   int             `json:"localId"`
	Project   string          `json:"project"`
	Fuzzer    string          `json:"fuzzer"`
	Sanitizer string          `json:"sanitizer"`
	CrashType string          `json:"crash_type"`
	Severity  string          `json:"severity"`
	Report    arvoReport      `json:"report"`
	FixCommit json.RawMessage `json:"fix_commit"`
	RepoAddr  string          `json:"repo_addr"`
}

type arvoReport struct {
	Comments []arvoComment `json:"comments"`
}

type arvoComment struct {
	Content string `json:"content"`
}

func cmdStaticLeadARVOCalibrate(args []string) {
	fs := flag.NewFlagSet("static-lead arvo-calibrate", flag.ExitOnError)
	metaPath := fs.String("meta", "", "ARVO meta JSON file or directory")
	patchDir := fs.String("patch-dir", "", "optional ARVO patches directory")
	outPath := fs.String("out", "", "optional JSONL output path; stdout-only when empty")
	sourceRev := fs.String("source-rev", "", "exact ARVO-Meta source revision")
	limit := fs.Int("n", 0, "maximum records to process; <=0 means all")
	asJSON := fs.Bool("json", false, "emit JSON array")
	_ = fs.Parse(args)
	if strings.TrimSpace(*metaPath) == "" {
		fmt.Fprintln(os.Stderr, "static-lead arvo-calibrate: -meta required")
		os.Exit(2)
	}
	paths, err := arvoMetaPaths(*metaPath, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static-lead arvo-calibrate:", err)
		os.Exit(1)
	}
	var records []arvoCalibrationRecord
	for _, path := range paths {
		rec, err := arvoCalibrationFromFile(path, *patchDir, *sourceRev)
		if err != nil {
			fmt.Fprintln(os.Stderr, "static-lead arvo-calibrate:", err)
			os.Exit(2)
		}
		records = append(records, rec)
	}
	if strings.TrimSpace(*outPath) != "" {
		if err := appendARVOCalibrationRecords(*outPath, records); err != nil {
			fmt.Fprintln(os.Stderr, "static-lead arvo-calibrate:", err)
			os.Exit(1)
		}
	}
	if *asJSON {
		emitJSON(records)
		return
	}
	for _, rec := range records {
		fmt.Printf("arvo %d %s primitive=%s patch=%s meta=%s patch_sha=%s\n",
			rec.LocalID,
			rec.Project,
			rec.PrimitiveClass,
			rec.PatchShape,
			rec.MetaSHA256,
			firstNonEmpty([]string{rec.PatchSHA256}, "NONE"),
		)
	}
}

func arvoMetaPaths(path string, limit int) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		paths = append(paths, filepath.Join(path, ent.Name()))
	}
	sort.Strings(paths)
	if limit > 0 && len(paths) > limit {
		paths = paths[:limit]
	}
	return paths, nil
}

func arvoCalibrationFromFile(path, patchDir, sourceRev string) (arvoCalibrationRecord, error) {
	metaBytes, err := os.ReadFile(path)
	if err != nil {
		return arvoCalibrationRecord{}, err
	}
	var meta arvoMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return arvoCalibrationRecord{}, err
	}
	metaSHA := sha256Hex(metaBytes)
	patchPath := ""
	patchSHA := ""
	patchShape := "patch-missing"
	if strings.TrimSpace(patchDir) != "" && meta.LocalID != 0 {
		candidate := filepath.Join(patchDir, fmt.Sprintf("%d.diff", meta.LocalID))
		if patchBytes, err := os.ReadFile(candidate); err == nil {
			patchPath = candidate
			patchSHA = sha256Hex(patchBytes)
			patchShape = classifyPatchShape(string(patchBytes))
		}
	}
	crashState, fuzzTarget, repro := parseARVOReport(meta.Report)
	srcRev := strings.TrimSpace(sourceRev)
	if srcRev == "" {
		srcRev = "meta_sha256:" + metaSHA
	}
	provenance := fmt.Sprintf("source=ARVO-Meta;source_rev=%s;meta_sha256=%s;patch_sha256=%s", srcRev, metaSHA, firstNonEmpty([]string{patchSHA}, "NONE"))
	return arvoCalibrationRecord{
		Unix:           time.Now().Unix(),
		Source:         "arvo",
		SourceRev:      srcRev,
		LocalID:        meta.LocalID,
		Project:        meta.Project,
		Repo:           meta.RepoAddr,
		Fix:            meta.Fix,
		FixCommits:     arvoFixCommits(meta.FixCommit),
		Fuzzer:         meta.Fuzzer,
		Sanitizer:      meta.Sanitizer,
		CrashType:      meta.CrashType,
		Severity:       meta.Severity,
		PrimitiveClass: primitiveClassForCrashType(meta.CrashType),
		CrashState:     crashState,
		FuzzTarget:     fuzzTarget,
		ReproducerURL:  repro,
		PatchPath:      patchPath,
		PatchShape:     patchShape,
		MetaSHA256:     metaSHA,
		PatchSHA256:    patchSHA,
		Provenance:     provenance,
		APPLEWORMUse:        "calibration-only: use crash-state and patch-shape to rank Apple static leads; never treat OSS-Fuzz repros as Apple Gate-0 proof",
	}, nil
}

func appendARVOCalibrationRecords(path string, records []arvoCalibrationRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, rec := range records {
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return nil
}

func parseARVOReport(report arvoReport) ([]string, string, string) {
	for _, comment := range report.Comments {
		lines := strings.Split(comment.Content, "\n")
		var crashState []string
		inCrashState := false
		var fuzzTarget, repro string
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "Fuzz Target:") {
				fuzzTarget = strings.TrimSpace(strings.TrimPrefix(trimmed, "Fuzz Target:"))
			}
			if strings.HasPrefix(trimmed, "Reproducer Testcase:") {
				repro = strings.TrimSpace(strings.TrimPrefix(trimmed, "Reproducer Testcase:"))
			}
			if strings.HasPrefix(trimmed, "Crash State:") {
				inCrashState = true
				continue
			}
			if inCrashState {
				if trimmed == "" {
					inCrashState = false
					continue
				}
				crashState = append(crashState, trimmed)
			}
		}
		if len(crashState) > 0 || fuzzTarget != "" || repro != "" {
			return crashState, fuzzTarget, repro
		}
	}
	return nil, "", ""
}

func classifyPatchShape(diff string) string {
	added := addedDiffText(diff)
	lower := strings.ToLower(added)
	hasGuard := strings.Contains(lower, "if ") || strings.Contains(lower, "if(") || strings.Contains(lower, "check") || strings.Contains(lower, "assert") || strings.Contains(lower, "return")
	switch {
	case hasGuard && externalContainsAny(lower, "length", " len", "size", "capacity", "bounds"):
		return "length-or-size-guard-added"
	case hasGuard && externalContainsAny(lower, "index", "offset", "position", "cursor"):
		return "index-or-offset-guard-added"
	case hasGuard:
		return "guard-added"
	case externalContainsAny(lower, "resize", "reserve", "calloc", "malloc", "new "):
		return "allocation-shape-changed"
	case strings.TrimSpace(diff) == "":
		return "patch-empty"
	default:
		return "patch-shape-unknown"
	}
}

func addedDiffText(diff string) string {
	var added []string
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+++") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			added = append(added, strings.TrimPrefix(line, "+"))
		}
	}
	return strings.Join(added, "\n")
}

func primitiveClassForCrashType(crashType string) string {
	lower := strings.ToLower(crashType)
	switch {
	case strings.Contains(lower, "heap-buffer-overflow") && strings.Contains(lower, "read"):
		return "oob-read"
	case strings.Contains(lower, "heap-buffer-overflow") && strings.Contains(lower, "write"):
		return "oob-write"
	case strings.Contains(lower, "stack-buffer-overflow"):
		return "stack-overflow"
	case strings.Contains(lower, "use-after-free"):
		return "use-after-free"
	case strings.Contains(lower, "integer-overflow"):
		return "integer-overflow"
	case strings.Contains(lower, "null"):
		return "null-deref"
	case strings.Contains(lower, "uninitialized"):
		return "uninitialized-read"
	default:
		return "memory-safety"
	}
}

func arvoFixCommits(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return compactStrings([]string{one})
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return compactStrings(many)
	}
	return nil
}

func readBytesFromPath(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func sha256FileIfReadable(path string) (string, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return sha256Hex(body), true
}

func combinedSHA256(values ...string) string {
	h := sha256.New()
	for _, value := range values {
		_, _ = h.Write([]byte(value))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func stringField(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			return strings.TrimSpace(t)
		case float64:
			return strconv.FormatInt(int64(t), 10)
		case int:
			return strconv.Itoa(t)
		}
	}
	return ""
}

func intField(m map[string]any, keys ...string) int {
	if m == nil {
		return 0
	}
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case float64:
			return int(t)
		case int:
			return t
		case string:
			n, _ := strconv.Atoi(strings.TrimSpace(t))
			return n
		}
	}
	return 0
}

func firstNonZero(values ...int) int {
	for _, value := range values {
		if value != 0 {
			return value
		}
	}
	return 0
}

func externalContainsAny(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func compactStrings(values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
