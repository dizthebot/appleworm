package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/types"
)

type staticLeadPromotion struct {
	StaticLead             learning.StaticLead `json:"static_lead"`
	LeadRef                types.LeadRef       `json:"lead_ref"`
	Hypothesis             types.BugHypothesis `json:"hypothesis"`
	RuntimeProofRequired   string              `json:"runtime_proof_required"`
	NextCommand            string              `json:"next_command"`
	WitnessCommandTemplate string              `json:"witness_command_template,omitempty"`
	RejectIf               string              `json:"reject_if"`
}

func cmdStaticLead(args []string) {
	if len(args) == 0 {
		staticLeadUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "import":
		cmdStaticLeadImport(args[1:])
	case "ingest-dir":
		cmdStaticLeadIngestDir(args[1:])
	case "import-wsolver":
		cmdStaticLeadImportWsolver(args[1:])
	case "arvo-calibrate":
		cmdStaticLeadARVOCalibrate(args[1:])
	case "list":
		cmdStaticLeadList(args[1:])
	case "promote":
		cmdStaticLeadPromote(args[1:])
	default:
		staticLeadUsage()
		os.Exit(2)
	}
}

func cmdStaticLeadImport(args []string) {
	fs := flag.NewFlagSet("static-lead import", flag.ExitOnError)
	file := fs.String("file", "", "JSON file containing one static lead or an array of static leads; '-' reads stdin")
	rawJSON := fs.String("json", "", "inline JSON object or array to import")
	_ = fs.Parse(args)
	if strings.TrimSpace(*file) == "" && strings.TrimSpace(*rawJSON) == "" {
		fmt.Fprintln(os.Stderr, "static-lead import: -file or -json required")
		os.Exit(2)
	}
	if strings.TrimSpace(*file) != "" && strings.TrimSpace(*rawJSON) != "" {
		fmt.Fprintln(os.Stderr, "static-lead import: pass only one of -file or -json")
		os.Exit(2)
	}
	payload := []byte(*rawJSON)
	if strings.TrimSpace(*file) != "" {
		var err error
		if *file == "-" {
			payload, err = io.ReadAll(os.Stdin)
		} else {
			payload, err = os.ReadFile(*file)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "static-lead import:", err)
			os.Exit(1)
		}
	}
	leads, err := decodeStaticLeadPayload(payload)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static-lead import:", err)
		os.Exit(2)
	}
	var imported []learning.StaticLead
	for _, lead := range leads {
		row, err := learning.ImportStaticLead(lead)
		if err != nil {
			fmt.Fprintln(os.Stderr, "static-lead import:", err)
			os.Exit(2)
		}
		imported = append(imported, row)
	}
	for _, lead := range imported {
		fmt.Printf("imported %s\n", lead.ID)
	}
}

func cmdStaticLeadList(args []string) {
	fs := flag.NewFlagSet("static-lead list", flag.ExitOnError)
	n := fs.Int("n", 20, "maximum leads to list; <=0 means all")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	rows := learning.StaticLeads()
	if *n > 0 && len(rows) > *n {
		rows = rows[:*n]
	}
	if *asJSON {
		emitJSON(rows)
		return
	}
	if len(rows) == 0 {
		fmt.Println("(no static leads)")
		return
	}
	for _, lead := range rows {
		fmt.Printf("%s [%s] %s pattern=%s field=%s runtime=%s\n",
			lead.ID,
			firstNonEmpty([]string{lead.Status}, "open"),
			staticLeadTarget(lead),
			firstNonEmpty([]string{lead.PatternKind}, "?"),
			firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, "?"),
			firstNonEmpty([]string{lead.RequiredRuntimeArtifact}, "MISSING"),
		)
	}
}

func cmdStaticLeadPromote(args []string) {
	fs := flag.NewFlagSet("static-lead promote", flag.ExitOnError)
	id := fs.String("id", "", "static lead id")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	if strings.TrimSpace(*id) == "" {
		fmt.Fprintln(os.Stderr, "static-lead promote: -id required")
		os.Exit(2)
	}
	lead, ok := learning.StaticLeadByID(*id)
	if !ok {
		fmt.Fprintf(os.Stderr, "static-lead promote: unknown id %q\n", *id)
		os.Exit(1)
	}
	promotion := staticLeadPromotionFor(lead)
	if *asJSON {
		emitJSON(promotion)
		return
	}
	fmt.Printf("lead: %s\n", promotion.LeadRef.ID)
	fmt.Printf("target: %s\n", staticLeadTarget(lead))
	fmt.Printf("hypothesis: %s controls %s; missing check: %s\n",
		firstNonEmpty([]string{promotion.Hypothesis.TargetFn}, "?"),
		firstNonEmpty([]string{promotion.Hypothesis.ControllingField}, "?"),
		firstNonEmpty([]string{promotion.Hypothesis.MissingCheck}, "?"),
	)
	fmt.Printf("required: %s\n", promotion.RuntimeProofRequired)
	fmt.Printf("next: %s\n", promotion.NextCommand)
	if promotion.WitnessCommandTemplate != "" {
		fmt.Printf("witness-template: %s\n", promotion.WitnessCommandTemplate)
	}
}

func decodeStaticLeadPayload(payload []byte) ([]learning.StaticLead, error) {
	text := strings.TrimSpace(string(payload))
	if text == "" {
		return nil, fmt.Errorf("empty JSON")
	}
	if strings.HasPrefix(text, "[") {
		var leads []learning.StaticLead
		if err := json.Unmarshal([]byte(text), &leads); err != nil {
			return nil, err
		}
		if len(leads) == 0 {
			return nil, fmt.Errorf("empty static lead array")
		}
		return leads, nil
	}
	var lead learning.StaticLead
	if err := json.Unmarshal([]byte(text), &lead); err != nil {
		return nil, err
	}
	return []learning.StaticLead{lead}, nil
}

func staticLeadPromotionFor(lead learning.StaticLead) staticLeadPromotion {
	hyp := types.BugHypothesis{
		LeadID:           lead.ID,
		Mode:             types.ModeKnownLead,
		TargetFn:         lead.Function,
		TargetVaddr:      lead.VAddr,
		TargetBinary:     lead.ImagePath,
		ControllingField: firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, ""),
		MissingCheck:     lead.MissingCheck,
		TriggerSurface:   staticLeadPromotionConsumer(lead),
		Notes:            staticLeadHypothesisNotes(lead),
	}
	ref := types.LeadRef{
		ID:         lead.ID,
		Title:      staticLeadTitle(lead),
		Target:     staticLeadTarget(lead),
		BugSummary: staticLeadBugSummary(lead),
		Known:      &hyp,
	}
	return staticLeadPromotion{
		StaticLead:             lead,
		LeadRef:                ref,
		Hypothesis:             hyp,
		RuntimeProofRequired:   staticLeadRuntimeRequirement(lead),
		NextCommand:            staticLeadFeedbackActionCommand(lead),
		WitnessCommandTemplate: staticLeadWitnessCommandTemplate(lead),
		RejectIf:               staticLeadRejectIf(),
	}
}

func staticLeadTitle(lead learning.StaticLead) string {
	target := firstNonEmpty([]string{lead.Function, lead.ImagePath, lead.ID}, "static lead")
	pattern := strings.TrimSpace(lead.PatternKind)
	if pattern == "" {
		return target
	}
	return target + " " + pattern
}

func staticLeadTarget(lead learning.StaticLead) string {
	if lead.ImagePath != "" && lead.Function != "" {
		return lead.ImagePath + ":" + lead.Function
	}
	return firstNonEmpty([]string{lead.ImagePath, lead.Function, lead.ID}, "static lead")
}

func staticLeadBugSummary(lead learning.StaticLead) string {
	parts := []string{}
	if lead.PatternKind != "" {
		parts = append(parts, "pattern_kind="+lead.PatternKind)
	}
	if field := firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, ""); field != "" {
		parts = append(parts, "trusted_field="+field)
	}
	if lead.MissingCheck != "" {
		parts = append(parts, "missing_check="+lead.MissingCheck)
	}
	if lead.Sink != "" {
		parts = append(parts, "sink="+lead.Sink)
	}
	if len(parts) == 0 {
		return "static disasm hypothesis requiring Gate-0 runtime proof"
	}
	return strings.Join(parts, "; ")
}

func staticLeadHypothesisNotes(lead learning.StaticLead) string {
	parts := []string{staticLeadBugSummary(lead)}
	if len(lead.CallerChain) > 0 {
		parts = append(parts, "caller_chain="+strings.Join(lead.CallerChain, " <- "))
	}
	if lead.DisasmArtifact != "" {
		parts = append(parts, "disasm_artifact="+lead.DisasmArtifact)
	}
	if lead.ProvenanceSHA256 != "" {
		parts = append(parts, "provenance_sha256="+lead.ProvenanceSHA256)
	}
	if lead.WitnessFormat != "" {
		parts = append(parts, "witness_format="+lead.WitnessFormat)
	}
	if lead.WitnessPath != "" {
		parts = append(parts, "witness_path="+lead.WitnessPath)
	}
	if lead.TrustedFieldOffset != "" {
		parts = append(parts, fmt.Sprintf("witness_field=%s:%d:%s:%s",
			lead.TrustedFieldOffset,
			lead.WitnessFieldLength,
			firstNonEmpty([]string{lead.WitnessFieldEndian}, "le"),
			firstNonEmpty([]string{lead.WitnessFieldHint}, "count"),
		))
	}
	if lead.Notes != "" {
		parts = append(parts, "notes="+lead.Notes)
	}
	return strings.Join(parts, "; ")
}

func staticLeadPromotionConsumer(lead learning.StaticLead) string {
	return staticLeadYieldConsumer(lead)
}

func staticLeadPromotionRuntimeArtifact(lead learning.StaticLead) string {
	artifact := firstNonEmpty([]string{lead.RequiredRuntimeArtifact}, "Gate-0 runtime proof")
	if staticLeadHasXPCServiceSignal(lead) && staticLeadArtifactLooksKernelScoped(artifact) {
		return "Gate-0 runtime proof from a stock Apple XPC/Mach service victim"
	}
	return artifact
}

func staticLeadRuntimeRequirement(lead learning.StaticLead) string {
	return staticLeadPromotionRuntimeArtifact(lead) + "; distinct Apple victim/consumer required; static-only or same-process harness proof is HOLD"
}

func staticLeadFeedbackActionCommand(lead learning.StaticLead) string {
	target := staticLeadTarget(lead)
	input := strings.Join([]string{
		"pattern_kind=" + firstNonEmpty([]string{lead.PatternKind}, "unknown"),
		"trusted_field=" + firstNonEmpty([]string{lead.TrustedField, lead.TrustedFieldOffset}, "unnamed"),
		"missing_check=" + firstNonEmpty([]string{lead.MissingCheck}, "unnamed"),
		"sink=" + firstNonEmpty([]string{lead.Sink}, "unnamed"),
		"disasm_artifact=" + firstNonEmpty([]string{lead.DisasmArtifact}, "NONE"),
	}, " ")
	provenance := strings.Join([]string{
		"source=" + firstNonEmpty([]string{lead.Source}, "unknown"),
		"source_build=" + firstNonEmpty([]string{lead.SourceBuild}, "unknown"),
		"target_build=" + firstNonEmpty([]string{lead.TargetBuild}, "unknown"),
		"image_sha256=" + firstNonEmpty([]string{lead.ImageSHA256}, "unknown"),
		"provenance_sha256=" + firstNonEmpty([]string{lead.ProvenanceSHA256}, "unknown"),
	}, ";")
	runtimeArtifact := staticLeadPromotionRuntimeArtifact(lead)
	stopRule := runtimeArtifact + " from a distinct Apple victim/consumer permits promotion; otherwise pair observation with HOLD/blocker"
	return fmt.Sprintf("./bin/appleworm-mem feedback action -lead %s -action-type static-audit -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -provenance %s",
		shellQuote(lead.ID),
		shellQuote(target),
		shellQuote(input),
		shellQuote("source/disasm anchor names pattern_kind and trusted_field before mutation"),
		shellQuote(staticLeadRuntimeRequirement(lead)),
		shellQuote(runtimeArtifact),
		shellQuote(stopRule),
		shellQuote(provenance),
	)
}

func staticLeadWitnessCommandTemplate(lead learning.StaticLead) string {
	offset := strings.TrimSpace(lead.TrustedFieldOffset)
	if offset == "" {
		return ""
	}
	format := firstNonEmpty([]string{lead.WitnessFormat}, "<format>")
	witness := firstNonEmpty([]string{lead.WitnessPath}, "<decoding-sample>")
	length := lead.WitnessFieldLength
	if length == 0 {
		length = 4
	}
	endian := firstNonEmpty([]string{lead.WitnessFieldEndian}, "le")
	hint := firstNonEmpty([]string{lead.WitnessFieldHint}, "count")
	strategy := "interesting32-" + endian
	if strings.EqualFold(format, "usd") || strings.EqualFold(endian, "text") {
		strategy = "text-digits"
	}
	seedSHA := staticLeadWitnessSHA256(witness)
	if seedSHA == "" {
		seedSHA = "<seed-sha256>"
	}
	anchorFunction := firstNonEmpty([]string{lead.Function}, "<anchor-function>")
	coverageTarget := firstNonEmpty([]string{lead.Sink, lead.Function}, "<coverage-target>")
	cmd := fmt.Sprintf("./bin/appleworm-fuzz -format %s -witness %s -witness-fields %s -witness-length %d -witness-endian %s -witness-hint %s -anchor-function %s -anchor-field %s -anchor-strategy %s -coverage-target %s -replay-oracle %s -seed-sha256 %s",
		shellQuote(format),
		shellQuote(witness),
		shellQuote(offset),
		length,
		shellQuote(endian),
		shellQuote(hint),
		shellQuote(anchorFunction),
		shellQuote(firstNonEmpty([]string{lead.TrustedField, hint}, "count")),
		shellQuote(strategy),
		shellQuote(coverageTarget),
		shellQuote("pocrunner outcome plus FZ harness marker replay"),
		shellQuote(seedSHA),
	)
	if lead.WitnessPreserveLead > 0 {
		cmd += fmt.Sprintf(" -witness-preserve %d", lead.WitnessPreserveLead)
	}
	if lead.WitnessFormat == "" || lead.WitnessPath == "" {
		cmd += " # fill format/sample after confirming the Apple consumer path"
	}
	return cmd
}

func staticLeadWitnessSHA256(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "<") {
		return ""
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func staticLeadRejectIf() string {
	return "static lead treated as proof; same-process harness constructs fake context; no distinct Apple victim/consumer; no proof attacker input reaches the leaf; blind/random fuzzing; SIP-off-only artifact when SIP-on is required"
}

func staticLeadUsage() {
	fmt.Fprint(os.Stderr, `static-lead commands:
  static-lead import (-file lead.json|-json '{"image_path":"...","function":"...","pattern_kind":"...","required_runtime_artifact":"..."}')
  static-lead ingest-dir [-root work/static-ingest] [-json] [-dry-run]
static-lead import-wsolver -report wsolver_report.json -target-build BUILD -required-runtime-artifact TEXT [-backtest-id ID] [-pre ghidra_pre.json] [-llm llm_triage.json] [-witness-map witness.json] [-json] [-dry-run]
  static-lead arvo-calibrate -meta <file-or-dir> [-patch-dir DIR] [-out data/learning/arvo_calibration.jsonl] [-json]
  static-lead list [-n N] [-json]
  static-lead promote -id ID [-json]
`)
}
