package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func cmdRE(args []string) {
	if len(args) == 0 {
		reUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "emit-static-lead":
		cmdREEmitStaticLead(args[1:])
	default:
		reUsage()
		os.Exit(2)
	}
}

func cmdREEmitStaticLead(args []string) {
	fs := flag.NewFlagSet("re emit-static-lead", flag.ExitOnError)
	id := fs.String("id", "", "optional stable lead id; generated from structured fields when empty")
	source := fs.String("source", "", "RE source/tool/session label")
	sourceBuild := fs.String("source-build", "", "build the static bytes came from")
	targetBuild := fs.String("target-build", "", "runtime build to validate against")
	image := fs.String("image", "", "Mach-O image/framework/kext path")
	imageSHA := fs.String("image-sha256", "", "sha256 of the image bytes")
	fn := fs.String("function", "", "target function/symbol")
	vaddr := fs.String("vaddr", "", "target virtual address")
	ruleID := fs.String("rule-id", "", "static rule id")
	ruleVersion := fs.String("rule-version", "", "static rule version")
	backtestID := fs.String("backtest-id", "", "known-finding backtest/calibration id for rule-driven static sweeps")
	patternKind := fs.String("pattern-kind", "", "typed pattern: trusted-length-index|overflow-or-allocation-size-guard|refcount-lifetime-window|unlocked-shared-state|dynamic-type-assumption|...")
	trustedField := fs.String("trusted-field", "", "attacker-controlled trusted field")
	trustedOffset := fs.String("trusted-field-offset", "", "field offset suitable for witness steering")
	missingCheck := fs.String("missing-check", "", "guard/check missing at the sink")
	sink := fs.String("sink", "", "copy/read/allocation/array/sink reached by the field")
	callerChain := fs.String("caller-chain", "", "comma-separated caller chain")
	boundary := fs.String("boundary", "", "real Apple consumer/boundary hypothesis")
	required := fs.String("required-runtime-artifact", "", "Gate-0 artifact required before this can be a finding")
	disasmArtifact := fs.String("disasm-artifact", "", "path to disassembly/source evidence")
	provenanceSHA := fs.String("provenance-sha256", "", "sha256 tying source/build/artifact provenance")
	witnessFormat := fs.String("witness-format", "", "format family for appleworm-fuzz witness replay")
	witnessPath := fs.String("witness-path", "", "path to symbolic/concolic witness or decoding sample")
	witnessLength := fs.Int("witness-length", 0, "trusted witness field width in bytes")
	witnessEndian := fs.String("witness-endian", "", "trusted witness field endianness: le|be")
	witnessHint := fs.String("witness-hint", "", "trusted witness field hint: count|size|index|width|height|tile")
	witnessPreserve := fs.Int("witness-preserve", 0, "bytes at start of witness to preserve")
	skill := fs.String("skill", "", "recommended APPLEWORM skill/lane")
	reward := fs.Int("reward-ceiling", 0, "estimated reward ceiling in USD")
	status := fs.String("status", "", "lead status, default open")
	notes := fs.String("notes", "", "short structured note")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	lead, err := learning.ImportStaticLead(learning.StaticLead{
		ID:                      *id,
		Source:                  *source,
		SourceBuild:             *sourceBuild,
		TargetBuild:             *targetBuild,
		ImagePath:               *image,
		ImageSHA256:             *imageSHA,
		Function:                *fn,
		VAddr:                   *vaddr,
		RuleID:                  *ruleID,
		RuleVersion:             *ruleVersion,
		BacktestID:              *backtestID,
		PatternKind:             *patternKind,
		TrustedField:            *trustedField,
		TrustedFieldOffset:      *trustedOffset,
		MissingCheck:            *missingCheck,
		Sink:                    *sink,
		CallerChain:             splitCSV(*callerChain),
		BoundaryHypothesis:      *boundary,
		RequiredRuntimeArtifact: *required,
		DisasmArtifact:          *disasmArtifact,
		ProvenanceSHA256:        *provenanceSHA,
		WitnessFormat:           *witnessFormat,
		WitnessPath:             *witnessPath,
		WitnessFieldLength:      *witnessLength,
		WitnessFieldEndian:      *witnessEndian,
		WitnessFieldHint:        *witnessHint,
		WitnessPreserveLead:     *witnessPreserve,
		Skill:                   *skill,
		RewardCeilingUSD:        *reward,
		Status:                  *status,
		Notes:                   *notes,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "re emit-static-lead:", err)
		os.Exit(2)
	}
	if *asJSON {
		emitJSON(lead)
		return
	}
	fmt.Printf("emitted static lead %s\n", lead.ID)
}

func reUsage() {
	fmt.Fprint(os.Stderr, `re commands:
re emit-static-lead -image PATH -function FN -pattern-kind KIND -required-runtime-artifact TEXT [static fields...] [-backtest-id ID] [-json]
`)
}
