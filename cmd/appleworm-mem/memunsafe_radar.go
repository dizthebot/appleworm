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
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const (
	memunsafeRadarKind             = "memunsafe-radar-refresh"
	memunsafeRadarLeadKey          = "memunsafe-radar:refresh"
	memunsafeRadarRuleVersion      = "memunsafe-radar/v1"
	memunsafeRadarDefaultLimit     = 50
	memunsafeRadarDefaultMaxFiles  = 12000
	memunsafeRadarDefaultMaxFileMB = 96
	memunsafeRadarDefaultReadKB    = 2048
)

var memunsafeRadarSlugRe = regexp.MustCompile(`[^a-z0-9]+`)

type memunsafeRadarScanOptions struct {
	Roots        []string
	OutPath      string
	Limit        int
	MaxFiles     int
	MaxFileBytes int64
	MaxReadBytes int64
	ImportStatic bool
	Now          time.Time
}

type memunsafeRadarReport struct {
	Unix           int64                   `json:"unix"`
	GeneratedAtUTC string                  `json:"generated_at_utc"`
	RuleVersion    string                  `json:"rule_version"`
	Roots          []string                `json:"roots"`
	Artifact       string                  `json:"artifact,omitempty"`
	TargetBuild    string                  `json:"target_build,omitempty"`
	ScannedFiles   int                     `json:"scanned_files"`
	SkippedFiles   int                     `json:"skipped_files"`
	ErroredFiles   int                     `json:"errored_files"`
	CandidateCount int                     `json:"candidate_count"`
	ImportedCount  int                     `json:"imported_count,omitempty"`
	DuplicateCount int                     `json:"duplicate_count,omitempty"`
	StaticLeadIDs  []string                `json:"static_lead_ids,omitempty"`
	Findings       []memunsafeRadarFinding `json:"findings"`
}

type memunsafeRadarFinding struct {
	ID                      string   `json:"id"`
	ImagePath               string   `json:"image_path"`
	ImageSHA256             string   `json:"image_sha256,omitempty"`
	SampleSHA256            string   `json:"sample_sha256"`
	FileSize                int64    `json:"file_size"`
	Score                   int      `json:"score"`
	PatternKind             string   `json:"pattern_kind"`
	TrustedField            string   `json:"trusted_field"`
	Sink                    string   `json:"sink"`
	MissingCheck            string   `json:"missing_check"`
	BoundaryHypothesis      string   `json:"boundary_hypothesis"`
	Skill                   string   `json:"skill"`
	RewardCeilingUSD        int      `json:"reward_ceiling_usd"`
	RequiredRuntimeArtifact string   `json:"required_runtime_artifact"`
	Evidence                []string `json:"evidence"`
	Notes                   string   `json:"notes,omitempty"`
}

type memunsafeRadarSignal struct {
	ID      string
	Label   string
	Skill   string
	Reward  int
	Weight  int
	Path    []string
	Strings []string
}

type memunsafeRadarSignalHit struct {
	ID      string
	Label   string
	Skill   string
	Reward  int
	Weight  int
	Matched []string
}

func cmdMemunsafeRadar(args []string) {
	if len(args) == 0 {
		memunsafeRadarUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "scan":
		cmdMemunsafeRadarScan(args[1:])
	case "list":
		cmdMemunsafeRadarList(args[1:])
	default:
		memunsafeRadarUsage()
		os.Exit(2)
	}
}

func cmdMemunsafeRadarScan(args []string) {
	fs := flag.NewFlagSet("memunsafe-radar scan", flag.ExitOnError)
	var roots multiPathFlag
	fs.Var(&roots, "root", "root path to scan; repeatable; defaults to APPLEWORM_MEMUNSAFE_RADAR_ROOTS or high-signal macOS roots")
	outPath := fs.String("out", memunsafeRadarDefaultArtifactPath(), "JSON artifact path")
	limit := fs.Int("limit", memunsafeRadarDefaultLimit, "maximum findings to retain/import")
	maxFiles := fs.Int("max-files", memunsafeRadarDefaultMaxFiles, "maximum candidate files to inspect")
	maxFileMB := fs.Int("max-file-mb", memunsafeRadarDefaultMaxFileMB, "skip files larger than this before reading")
	maxReadKB := fs.Int("max-read-kb", memunsafeRadarDefaultReadKB, "maximum bytes to read from each candidate file")
	importStatic := fs.Bool("import-static", false, "append new findings to data/learning/static_leads.jsonl")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	opts := memunsafeRadarScanOptions{
		Roots:        []string(roots),
		OutPath:      *outPath,
		Limit:        *limit,
		MaxFiles:     *maxFiles,
		MaxFileBytes: int64(*maxFileMB) * 1024 * 1024,
		MaxReadBytes: int64(*maxReadKB) * 1024,
		ImportStatic: *importStatic,
	}
	report, err := scanMemunsafeRadar(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memunsafe-radar scan:", err)
		os.Exit(1)
	}
	if *asJSON {
		emitJSON(report)
		return
	}
	fmt.Printf("memunsafe-radar scan: scanned=%d skipped=%d errors=%d findings=%d imported=%d duplicates=%d artifact=%s\n",
		report.ScannedFiles, report.SkippedFiles, report.ErroredFiles, report.CandidateCount, report.ImportedCount, report.DuplicateCount, report.Artifact)
	for _, finding := range report.Findings {
		fmt.Printf("%s score=%d reward=%d pattern=%s field=%s sink=%s boundary=%s\n",
			finding.ID, finding.Score, finding.RewardCeilingUSD, finding.PatternKind, finding.TrustedField, finding.Sink, finding.BoundaryHypothesis)
	}
}

func cmdMemunsafeRadarList(args []string) {
	fs := flag.NewFlagSet("memunsafe-radar list", flag.ExitOnError)
	artifact := fs.String("artifact", memunsafeRadarDefaultArtifactPath(), "scanner JSON artifact")
	n := fs.Int("n", 20, "maximum findings to list; <=0 means all")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	report, err := readMemunsafeRadarReport(*artifact)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memunsafe-radar list:", err)
		os.Exit(1)
	}
	if *n > 0 && len(report.Findings) > *n {
		report.Findings = report.Findings[:*n]
		report.CandidateCount = len(report.Findings)
	}
	if *asJSON {
		emitJSON(report)
		return
	}
	fmt.Printf("memunsafe-radar artifact=%s generated=%s findings=%d scanned=%d\n", *artifact, report.GeneratedAtUTC, len(report.Findings), report.ScannedFiles)
	for _, finding := range report.Findings {
		fmt.Printf("%s score=%d pattern=%s field=%s sink=%s boundary=%s\n",
			finding.ID, finding.Score, finding.PatternKind, finding.TrustedField, finding.Sink, finding.BoundaryHypothesis)
	}
}

func scanMemunsafeRadar(opts memunsafeRadarScanOptions) (memunsafeRadarReport, error) {
	opts = normalizeMemunsafeRadarScanOptions(opts)
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report := memunsafeRadarReport{
		Unix:           now.Unix(),
		GeneratedAtUTC: now.Format(time.RFC3339),
		RuleVersion:    memunsafeRadarRuleVersion,
		Roots:          opts.Roots,
		Artifact:       opts.OutPath,
		TargetBuild:    memunsafeRadarTargetBuild(),
	}
	var findings []memunsafeRadarFinding
	seenFinding := map[string]bool{}
	for rootIndex, root := range opts.Roots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		if report.ScannedFiles >= opts.MaxFiles {
			break
		}
		rootBudget := memunsafeRadarRootBudget(opts.MaxFiles-report.ScannedFiles, len(opts.Roots)-rootIndex)
		rootScanned := 0
		info, err := os.Stat(root)
		if err != nil {
			report.ErroredFiles++
			continue
		}
		if !info.IsDir() {
			finding, ok, err := scanMemunsafeRadarFile(root, info, opts, report.TargetBuild)
			if err != nil {
				report.ErroredFiles++
				continue
			}
			report.ScannedFiles++
			if ok && !seenFinding[finding.ID] {
				seenFinding[finding.ID] = true
				findings = append(findings, finding)
			}
			continue
		}
		err = filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
			if err != nil {
				report.ErroredFiles++
				return nil
			}
			if report.ScannedFiles >= opts.MaxFiles || rootScanned >= rootBudget {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if path != root && memunsafeRadarSkipDir(path) {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil {
				report.ErroredFiles++
				return nil
			}
			if !memunsafeRadarCandidatePath(path, info, opts.MaxFileBytes) {
				report.SkippedFiles++
				return nil
			}
			finding, ok, err := scanMemunsafeRadarFile(path, info, opts, report.TargetBuild)
			if err != nil {
				report.ErroredFiles++
				return nil
			}
			report.ScannedFiles++
			rootScanned++
			if ok && !seenFinding[finding.ID] {
				seenFinding[finding.ID] = true
				findings = append(findings, finding)
			}
			return nil
		})
		if err != nil {
			return report, err
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		// Prefer a live path when the complete image bytes are identical.
		if findings[i].ImageSHA256 != "" && findings[i].ImageSHA256 == findings[j].ImageSHA256 {
			iTemplate := strings.Contains(findings[i].ImagePath, "/System/Library/Templates/Data/")
			jTemplate := strings.Contains(findings[j].ImagePath, "/System/Library/Templates/Data/")
			if iTemplate != jTemplate {
				return !iTemplate
			}
		}
		if findings[i].Score != findings[j].Score {
			return findings[i].Score > findings[j].Score
		}
		if findings[i].RewardCeilingUSD != findings[j].RewardCeilingUSD {
			return findings[i].RewardCeilingUSD > findings[j].RewardCeilingUSD
		}
		return findings[i].ID < findings[j].ID
	})
	priorDuplicates := 0
	if opts.ImportStatic {
		selected := make([]memunsafeRadarFinding, 0, min(len(findings), opts.Limit))
		prior := learning.StaticLeads()
		for _, finding := range findings {
			lead := memunsafeRadarStaticLead(finding, report)
			if _, ok := matchingMemunsafeRadarStaticLead(prior, lead); ok {
				priorDuplicates++
				continue
			}
			prior = append(prior, lead)
			selected = append(selected, finding)
			if opts.Limit > 0 && len(selected) >= opts.Limit {
				break
			}
		}
		findings = selected
	} else if opts.Limit > 0 && len(findings) > opts.Limit {
		findings = findings[:opts.Limit]
	}
	report.Findings = findings
	report.CandidateCount = len(findings)
	if opts.ImportStatic {
		imported, duplicates, ids, err := importMemunsafeRadarStaticLeads(findings, report)
		if err != nil {
			return report, err
		}
		report.ImportedCount = imported
		report.DuplicateCount = priorDuplicates + duplicates
		report.StaticLeadIDs = ids
	}
	if strings.TrimSpace(opts.OutPath) != "" {
		if err := writeMemunsafeRadarReport(opts.OutPath, report); err != nil {
			return report, err
		}
	}
	return report, nil
}

func memunsafeRadarRootBudget(remainingFiles, remainingRoots int) int {
	if remainingFiles <= 0 {
		return 0
	}
	if remainingRoots <= 0 {
		return remainingFiles
	}
	budget := (remainingFiles + remainingRoots - 1) / remainingRoots
	if budget < 1 {
		return 1
	}
	return budget
}

func normalizeMemunsafeRadarScanOptions(opts memunsafeRadarScanOptions) memunsafeRadarScanOptions {
	opts.Roots = compactMemunsafeRadarStrings(opts.Roots)
	if len(opts.Roots) == 0 {
		opts.Roots = memunsafeRadarDefaultRoots()
	}
	if opts.Limit == 0 {
		opts.Limit = memunsafeRadarDefaultLimit
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = memunsafeRadarDefaultMaxFiles
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = memunsafeRadarDefaultMaxFileMB * 1024 * 1024
	}
	if opts.MaxReadBytes <= 0 {
		opts.MaxReadBytes = memunsafeRadarDefaultReadKB * 1024
	}
	if opts.MaxReadBytes > opts.MaxFileBytes {
		opts.MaxReadBytes = opts.MaxFileBytes
	}
	if strings.TrimSpace(opts.OutPath) == "" {
		opts.OutPath = memunsafeRadarDefaultArtifactPath()
	}
	return opts
}

func scanMemunsafeRadarFile(path string, info os.FileInfo, opts memunsafeRadarScanOptions, targetBuild string) (memunsafeRadarFinding, bool, error) {
	raw, err := readMemunsafeRadarSample(path, opts.MaxReadBytes)
	if err != nil {
		return memunsafeRadarFinding{}, false, err
	}
	sampleSHA := sha256HexLocal(raw)
	imageSHA := ""
	if int64(len(raw)) == info.Size() {
		imageSHA = sampleSHA
	}
	strs := extractMemunsafeRadarStrings(raw, 4, 160, 700)
	boundaryHits := matchMemunsafeRadarSignals(path, strs, memunsafeRadarBoundarySignals())
	sinkHits := matchMemunsafeRadarSignals(path, strs, memunsafeRadarSinkSignals())
	fieldHits := matchMemunsafeRadarSignals(path, strs, memunsafeRadarFieldSignals())
	stateHits := matchMemunsafeRadarSignals(path, strs, memunsafeRadarStateSignals())
	if len(boundaryHits) == 0 || len(fieldHits) == 0 || (len(sinkHits) == 0 && len(stateHits) < 2) {
		return memunsafeRadarFinding{}, false, nil
	}
	score := memunsafeRadarScore(boundaryHits, sinkHits, fieldHits, stateHits, path)
	if score < 38 {
		return memunsafeRadarFinding{}, false, nil
	}
	boundary := bestMemunsafeRadarHit(boundaryHits)
	sink := bestMemunsafeRadarHit(sinkHits)
	field := bestMemunsafeRadarHit(fieldHits)
	state := bestMemunsafeRadarHit(stateHits)
	pattern := memunsafeRadarPatternKind(boundary, sink, field, state)
	sinkLabel := sink.Label
	if sinkLabel == "" {
		sinkLabel = state.Label
	}
	reward := memunsafeRadarReward(boundary, sink, state)
	evidence := memunsafeRadarEvidence(boundaryHits, sinkHits, fieldHits, stateHits)
	id := memunsafeRadarFindingID(path, pattern, field.Label, sinkLabel, sampleSHA)
	skill := firstNonEmpty([]string{boundary.Skill, state.Skill}, "lead-brainstorm")
	return memunsafeRadarFinding{
		ID:                      id,
		ImagePath:               path,
		ImageSHA256:             imageSHA,
		SampleSHA256:            sampleSHA,
		FileSize:                info.Size(),
		Score:                   score,
		PatternKind:             pattern,
		TrustedField:            field.Label,
		Sink:                    sinkLabel,
		MissingCheck:            memunsafeRadarMissingCheck(pattern, field.Label, sinkLabel),
		BoundaryHypothesis:      boundary.Label,
		Skill:                   skill,
		RewardCeilingUSD:        reward,
		RequiredRuntimeArtifact: memunsafeRadarRequiredArtifact(boundary.Label, pattern, field.Label, sinkLabel),
		Evidence:                evidence,
		Notes:                   memunsafeRadarNotes(targetBuild, state),
	}, true, nil
}

func importMemunsafeRadarStaticLeads(findings []memunsafeRadarFinding, report memunsafeRadarReport) (int, int, []string, error) {
	imported := 0
	duplicates := 0
	var ids []string
	prior := learning.StaticLeads()
	for _, finding := range findings {
		lead := memunsafeRadarStaticLead(finding, report)
		if existing, ok := matchingMemunsafeRadarStaticLead(prior, lead); ok {
			duplicates++
			ids = append(ids, existing.ID)
			continue
		}
		row, err := learning.ImportStaticLead(lead)
		if err != nil {
			return imported, duplicates, ids, err
		}
		imported++
		prior = append(prior, row)
		ids = append(ids, row.ID)
	}
	return imported, duplicates, ids, nil
}

func matchingMemunsafeRadarStaticLead(prior []learning.StaticLead, lead learning.StaticLead) (learning.StaticLead, bool) {
	for _, existing := range prior {
		if sameMemunsafeRadarStaticLeadProvenance(existing, lead) {
			return existing, true
		}
	}
	return learning.StaticLead{}, false
}

func sameMemunsafeRadarStaticLeadProvenance(a, b learning.StaticLead) bool {
	return strings.TrimSpace(a.Source) == strings.TrimSpace(b.Source) &&
		strings.TrimSpace(a.SourceBuild) == strings.TrimSpace(b.SourceBuild) &&
		strings.TrimSpace(a.TargetBuild) == strings.TrimSpace(b.TargetBuild) &&
		strings.TrimSpace(a.ImageSHA256) != "" &&
		strings.TrimSpace(b.ImageSHA256) != "" &&
		strings.EqualFold(strings.TrimSpace(a.ImageSHA256), strings.TrimSpace(b.ImageSHA256)) &&
		strings.TrimSpace(a.RuleID) == strings.TrimSpace(b.RuleID) &&
		strings.TrimSpace(a.RuleVersion) == strings.TrimSpace(b.RuleVersion) &&
		strings.TrimSpace(a.BacktestID) == strings.TrimSpace(b.BacktestID) &&
		strings.EqualFold(strings.TrimSpace(a.ProvenanceSHA256), strings.TrimSpace(b.ProvenanceSHA256))
}

func memunsafeRadarStaticLead(finding memunsafeRadarFinding, report memunsafeRadarReport) learning.StaticLead {
	return learning.StaticLead{
		Unix:                    report.Unix,
		ID:                      "static-lead:" + finding.ID,
		Source:                  "memunsafe-radar",
		SourceBuild:             "sample_sha256:" + finding.SampleSHA256,
		TargetBuild:             report.TargetBuild,
		ImagePath:               finding.ImagePath,
		ImageSHA256:             finding.ImageSHA256,
		RuleID:                  "memunsafe-radar.cluster",
		RuleVersion:             report.RuleVersion,
		BacktestID:              "memunsafe-radar-known-finding:" + report.RuleVersion,
		PatternKind:             finding.PatternKind,
		TrustedField:            finding.TrustedField,
		MissingCheck:            finding.MissingCheck,
		Sink:                    finding.Sink,
		BoundaryHypothesis:      finding.BoundaryHypothesis,
		RequiredRuntimeArtifact: finding.RequiredRuntimeArtifact,
		DisasmArtifact:          "memunsafe-radar local string/path cluster; RE exact leaf before mutation",
		ProvenanceSHA256:        finding.SampleSHA256,
		Skill:                   finding.Skill,
		RewardCeilingUSD:        finding.RewardCeilingUSD,
		Status:                  "open",
		Notes:                   strings.Join(append([]string{finding.Notes}, finding.Evidence...), "; "),
	}
}

func readMemunsafeRadarSample(path string, maxReadBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxReadBytes))
}

func extractMemunsafeRadarStrings(raw []byte, minLen, maxLen, limit int) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if b.Len() >= minLen {
			s := b.String()
			if len(s) > maxLen {
				s = s[:maxLen]
			}
			out = append(out, s)
		}
		b.Reset()
	}
	for _, c := range raw {
		if c >= 0x20 && c <= 0x7e {
			if b.Len() < maxLen {
				b.WriteByte(c)
			}
			continue
		}
		flush()
		if limit > 0 && len(out) >= limit {
			return out
		}
	}
	flush()
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func matchMemunsafeRadarSignals(path string, strs []string, signals []memunsafeRadarSignal) []memunsafeRadarSignalHit {
	pathLower := strings.ToLower(path)
	var hits []memunsafeRadarSignalHit
	for _, sig := range signals {
		var matched []string
		for _, term := range sig.Path {
			if term != "" && strings.Contains(pathLower, strings.ToLower(term)) {
				matched = append(matched, "path:"+term)
			}
		}
		for _, s := range strs {
			low := strings.ToLower(s)
			for _, term := range sig.Strings {
				if term != "" && strings.Contains(low, strings.ToLower(term)) {
					matched = append(matched, "string:"+term)
				}
			}
			if len(matched) >= 8 {
				break
			}
		}
		if len(matched) > 0 {
			hits = append(hits, memunsafeRadarSignalHit{
				ID:      sig.ID,
				Label:   sig.Label,
				Skill:   sig.Skill,
				Reward:  sig.Reward,
				Weight:  sig.Weight,
				Matched: compactMemunsafeRadarStrings(matched),
			})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Weight+len(hits[i].Matched) != hits[j].Weight+len(hits[j].Matched) {
			return hits[i].Weight+len(hits[i].Matched) > hits[j].Weight+len(hits[j].Matched)
		}
		return hits[i].ID < hits[j].ID
	})
	return hits
}

func memunsafeRadarBoundarySignals() []memunsafeRadarSignal {
	return []memunsafeRadarSignal{
		{ID: "webkit", Label: "Safari/WebKit content boundary", Skill: "browser-sandbox-chain", Reward: 250000, Weight: 18, Path: []string{"safari", "webkit", "webcontent", "javascriptcore", "gpu process", "gpuprocess"}, Strings: []string{"WebCore", "JavaScriptCore", "WKWebView", "WebProcess", "GPUProcess", "Safari", "Canvas", "StorageAccess", "WebsiteDataStore", "navigator", "fingerprint"}},
		{ID: "iokit", Label: "stock SIP-on kernel/IOKit userclient or device-served parser", Skill: "pac-dataonly-escalation", Reward: 500000, Weight: 20, Path: []string{".kext", "iokit", "driverextensions", "driverkit"}, Strings: []string{"IOUserClient", "IOExternalMethod", "IOExternalMethodArguments", "externalMethod", "IOUserClient2022", "getTargetAndMethodForIndex", "OSSerialize", "OSUnserialize", "bLength", "wTotalLength"}},
		{ID: "xpc", Label: "XPC/Mach service receiving untrusted client data", Skill: "xpc-lifetime-confusion", Reward: 100000, Weight: 16, Path: []string{".xpc", "xpcservices", "launchdaemons", "launchagents"}, Strings: []string{"xpc_connection", "xpc_dictionary_get", "xpc_array_get", "mach_msg", "bootstrap_check_in", "MIG", "com.apple.xpc"}},
		{ID: "quicklook", Label: "QuickLook/Spotlight/document parser victim", Skill: "reachability-harness-generator", Reward: 100000, Weight: 16, Path: []string{"quicklook", "spotlight", "mdimport", "mdworker", "qlgenerator", "thumbnail"}, Strings: []string{"QuickLook", "QLThumbnail", "mdworker", "MDImporter", "kMDItem", "UTType", "CGImageSource", "ImageIO"}},
		{ID: "network", Label: "network daemon/parser boundary", Skill: "network-daemon-parser", Reward: 100000, Weight: 14, Path: []string{"/usr/libexec", "sharing", "rapport", "network", "bluetooth", "cups", "nfs", "smb"}, Strings: []string{"nw_connection_receive", "recv", "recvfrom", "SSLRead", "CFReadStream", "listen", "accept", "http_parser", "Content-Length"}},
		{ID: "media-file", Label: "stock media/file parser consumer", Skill: "reachability-harness-generator", Reward: 100000, Weight: 12, Path: []string{"imageio", "coregraphics", "coremedia", "audiotoolbox", "modelio", "font", "archive", "compression", "pdf"}, Strings: []string{"CGImageSource", "AudioFile", "CMFormatDescription", "FontParser", "PDFDocument", "Archive", "Compression", "ModelIO"}},
	}
}

func memunsafeRadarSinkSignals() []memunsafeRadarSignal {
	return []memunsafeRadarSignal{
		{ID: "copy", Label: "bounded copy/read sink", Weight: 18, Strings: []string{"memcpy", "memmove", "bcopy", "copyBytes", "getBytes:length:", "CFDataGetBytePtr", "NSData bytes", "readBytes", "appendBytes:length:"}},
		{ID: "alloc", Label: "allocation or size-product sink", Weight: 16, Strings: []string{"malloc", "calloc", "realloc", "IOMalloc", "kalloc", "vm_allocate", "reserveCapacity", "setLength:", "withBytesNoCopy"}},
		{ID: "index", Label: "array/table index sink", Weight: 14, Strings: []string{"objectAtIndex", "CFArrayGetValueAtIndex", "NSArray", "NSMutableArray", "subscript", "table", "entries", "vector", "operator[]"}},
		{ID: "deserialize", Label: "deserialize/type sink", Weight: 14, Strings: []string{"NSKeyedUnarchiver", "NSSecureCoding", "decodeObjectForKey", "decodeBytes", "OSUnserialize", "CFPropertyListCreate", "xpc_dictionary_get_value", "xpc_dictionary_get_data"}},
		{ID: "lifetime", Label: "refcount/callback lifetime sink", Weight: 12, Strings: []string{"release", "retain", "dealloc", "dispatch_async", "completionHandler", "callback", "Block_release", "weak", "invalidate"}},
	}
}

func memunsafeRadarFieldSignals() []memunsafeRadarSignal {
	return []memunsafeRadarSignal{
		{ID: "length", Label: "attacker-controlled length/size field", Weight: 16, Strings: []string{"length", "len", "size", "byteLength", "Content-Length", "wTotalLength", "bLength", "payloadLength", "dataLength"}},
		{ID: "count", Label: "attacker-controlled count field", Weight: 15, Strings: []string{"count", "num", "numberOf", "entryCount", "itemCount", "bNum", "bNumber", "nitems", "arrayCount"}},
		{ID: "index", Label: "attacker-controlled index/offset field", Weight: 14, Strings: []string{"index", "idx", "offset", "tableOffset", "start", "end", "range", "cursor", "position"}},
		{ID: "type", Label: "attacker-controlled type/discriminator field", Weight: 12, Strings: []string{"type", "kind", "class", "selector", "discriminator", "tag", "TLV", "codec", "format"}},
		{ID: "state", Label: "attacker-controlled state/origin/session field", Weight: 11, Strings: []string{"state", "origin", "session", "bundleID", "auditToken", "token", "permission", "authorization", "profile"}},
	}
}

func memunsafeRadarStateSignals() []memunsafeRadarSignal {
	return []memunsafeRadarSignal{
		{ID: "privacy", Label: "privacy/data-protection state sink", Skill: "sandbox-tcc-bypass", Reward: 100000, Weight: 14, Path: []string{"privacy", "tcc", "safari", "webkit"}, Strings: []string{"authorizationStatus", "TCCAccess", "privacy", "sensitive", "protected data", "SecTaskCopyValueForEntitlement", "entitlement", "sandbox", "com.apple.private"}},
		{ID: "safari-fingerprint", Label: "Safari/WebKit fingerprinting or storage state sink", Skill: "browser-sandbox-chain", Reward: 250000, Weight: 15, Path: []string{"safari", "webkit", "webcontent"}, Strings: []string{"fingerprint", "canvas", "AudioContext", "deviceId", "enumerateDevices", "localStorage", "IndexedDB", "cookie", "WebsiteDataStore", "StorageAccess"}},
	}
}

func memunsafeRadarScore(boundaryHits, sinkHits, fieldHits, stateHits []memunsafeRadarSignalHit, path string) int {
	score := 0
	for _, group := range [][]memunsafeRadarSignalHit{boundaryHits, sinkHits, fieldHits, stateHits} {
		for _, hit := range group {
			score += hit.Weight + minInt(len(hit.Matched), 4)
		}
	}
	if strings.Contains(strings.ToLower(path), "com.apple.") || strings.Contains(path, "/System/") || strings.Contains(path, "/usr/libexec") {
		score += 8
	}
	if len(boundaryHits) > 1 {
		score += 6
	}
	if len(sinkHits) > 1 {
		score += 5
	}
	if len(fieldHits) > 1 {
		score += 5
	}
	return score
}

func bestMemunsafeRadarHit(hits []memunsafeRadarSignalHit) memunsafeRadarSignalHit {
	if len(hits) == 0 {
		return memunsafeRadarSignalHit{}
	}
	return hits[0]
}

func memunsafeRadarPatternKind(boundary, sink, field, state memunsafeRadarSignalHit) string {
	// A state hit overrides the sink-derived pattern only with >=2 matched
	// strings on a webkit/xpc boundary; one incidental `sandbox`/`canvas`
	// string in a plain daemon is not authorization-state evidence.
	if (state.ID == "privacy" || state.ID == "safari-fingerprint") && len(state.Matched) >= 2 && (boundary.ID == "webkit" || boundary.ID == "xpc") {
		return "authorization-state-confusion"
	}
	switch sink.ID {
	case "alloc":
		return "overflow-or-allocation-size-guard"
	case "deserialize":
		return "dynamic-type-assumption"
	case "lifetime":
		return "refcount-lifetime-window"
	default:
		if field.ID == "type" {
			return "dynamic-type-assumption"
		}
		return "trusted-length-index"
	}
}

func memunsafeRadarReward(boundary, sink, state memunsafeRadarSignalHit) int {
	reward := maxInt(boundary.Reward, state.Reward)
	switch boundary.ID {
	case "iokit":
		reward = maxInt(reward, 500000)
	case "webkit":
		reward = maxInt(reward, 250000)
	case "xpc", "quicklook", "network", "media-file":
		reward = maxInt(reward, 100000)
	}
	if sink.ID == "lifetime" && reward < 100000 {
		reward = 100000
	}
	if reward == 0 {
		reward = 100000
	}
	return reward
}

func memunsafeRadarMissingCheck(pattern, field, sink string) string {
	switch pattern {
	case "authorization-state-confusion":
		return "missing cross-check that caller/session/origin authorization state still gates sensitive data before " + sink
	case "overflow-or-allocation-size-guard":
		return "missing overflow/bounds check tying " + field + " to allocation and decoded input size before " + sink
	case "dynamic-type-assumption":
		return "missing type/discriminator validation before " + sink
	case "refcount-lifetime-window":
		return "missing ownership/state revalidation before asynchronous lifetime sink"
	default:
		return "missing bounds cross-check tying " + field + " to decoded buffer/descriptor length before " + sink
	}
}

func memunsafeRadarRequiredArtifact(boundary, pattern, field, sink string) string {
	return fmt.Sprintf("Gate-0 proof after RE anchoring: identify exact leaf/function and trusted field behind %s, then produce stock-boundary artifact for %s: distinct Apple victim receives attacker-controlled input, %s reaches %s, and crash/log/readback proves the primitive on the current build; no scanner-only or same-process proof",
		field, boundary, pattern, sink)
}

func memunsafeRadarNotes(targetBuild string, state memunsafeRadarSignalHit) string {
	parts := []string{"local deterministic string/path scan; no online LLM disassembly; RE exact leaf before mutation"}
	if targetBuild != "" {
		parts = append(parts, "target_build="+targetBuild)
	}
	if state.ID != "" {
		parts = append(parts, "adjacent_state_signal="+state.Label)
	}
	return strings.Join(parts, "; ")
}

func memunsafeRadarEvidence(groups ...[]memunsafeRadarSignalHit) []string {
	var out []string
	for _, group := range groups {
		for _, hit := range group {
			if hit.ID == "" {
				continue
			}
			out = append(out, hit.ID+"="+strings.Join(limitStrings(hit.Matched, 4), ","))
		}
	}
	return limitStrings(compactMemunsafeRadarStrings(out), 18)
}

func memunsafeRadarFindingID(path, pattern, field, sink, sampleSHA string) string {
	base := strings.ToLower(filepath.Base(path))
	if base == "" || base == "." || base == "/" {
		base = "macos-image"
	}
	base = memunsafeRadarSlugRe.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if len(base) > 54 {
		base = strings.Trim(base[:54], "-")
	}
	h := sha256.New()
	for _, value := range []string{path, pattern, field, sink, sampleSHA} {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
		_, _ = h.Write([]byte{0})
	}
	return "memunsafe-radar-" + base + "-" + hex.EncodeToString(h.Sum(nil))[:12]
}

func memunsafeRadarCandidatePath(path string, info os.FileInfo, maxFileBytes int64) bool {
	if info == nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxFileBytes {
		return false
	}
	low := strings.ToLower(path)
	if strings.Contains(low, "/resources/") || strings.Contains(low, "/assets/") || strings.Contains(low, "/headers/") {
		return false
	}
	if strings.HasSuffix(low, ".plist") || strings.HasSuffix(low, ".strings") || strings.HasSuffix(low, ".nib") || strings.HasSuffix(low, ".storyboardc") {
		return false
	}
	targetTokens := []string{
		".app/", ".xpc/", ".framework/", ".dylib", ".so", ".bundle/", ".appex/", ".kext/", ".driverextension/",
		"/usr/libexec/", "/sbin/", "/bin/", "/mach_services/", "/quicklook/", "/spotlight/", "safari", "webkit", "iokit",
	}
	for _, token := range targetTokens {
		if strings.Contains(low, token) {
			return true
		}
	}
	if info.Mode()&0o111 != 0 {
		return true
	}
	ext := filepath.Ext(low)
	return ext == "" && !strings.Contains(filepath.Base(low), ".")
}

func memunsafeRadarSkipDir(path string) bool {
	low := strings.ToLower(path)
	skipParts := []string{"/resources", "/assets", "/headers", "/_codesignature", "/localizations", ".lproj", "/documentation", "/man/"}
	for _, part := range skipParts {
		if strings.Contains(low, part) {
			return true
		}
	}
	return false
}

func memunsafeRadarDefaultRoots() []string {
	var roots []string
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_MEMUNSAFE_RADAR_ROOTS")); env != "" {
		roots = append(roots, filepath.SplitList(env)...)
	}
	defaults := []string{
		"/System/Library/PrivateFrameworks",
		"/System/Library/Frameworks",
		"/System/Library/CoreServices",
		"/System/Library/Extensions",
		"/System/Library/DriverExtensions",
		"/System/Library/QuickLook",
		"/System/Library/Spotlight",
		"/System/Applications",
		"/System/Cryptexes/App/System/Applications",
		"/System/Cryptexes/App/System/Library/PrivateFrameworks",
		"/usr/libexec",
	}
	roots = append(roots, defaults...)
	var existing []string
	seen := map[string]bool{}
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" || seen[root] {
			continue
		}
		if _, err := os.Stat(root); err == nil {
			existing = append(existing, root)
			seen[root] = true
		}
	}
	return existing
}

func memunsafeRadarDefaultArtifactPath() string {
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_MEMUNSAFE_RADAR_ARTIFACT")); env != "" {
		return env
	}
	return filepath.Join("data", "intel", "memunsafe_radar_latest.json")
}

func memunsafeRadarRefreshStaleAfter() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_MEMUNSAFE_RADAR_STALE_HOURS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * time.Hour
		}
	}
	return 24 * time.Hour
}

func memunsafeRadarTargetBuild() string {
	out, err := exec.Command("sw_vers", "-buildVersion").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func writeMemunsafeRadarReport(path string, report memunsafeRadarReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return os.WriteFile(path, body, 0o644)
}

func readMemunsafeRadarReport(path string) (memunsafeRadarReport, error) {
	var report memunsafeRadarReport
	body, err := os.ReadFile(path)
	if err != nil {
		return report, err
	}
	if err := json.Unmarshal(body, &report); err != nil {
		return report, err
	}
	return report, nil
}

func yieldNextFromMemunsafeRadar(opts yieldNextOptions) []yieldNextItem {
	if !opts.Autonomous {
		return nil
	}
	if strings.TrimSpace(os.Getenv("APPLEWORM_MEMUNSAFE_RADAR_DISABLE")) == "1" {
		return nil
	}
	if yieldNextLeadLeaseActive(memunsafeRadarLeadKey) {
		return nil
	}
	reward := 100000
	if opts.MinReward > 0 && reward < opts.MinReward {
		return nil
	}
	artifact := memunsafeRadarDefaultArtifactPath()
	due, reason := memunsafeRadarRefreshDue(artifact, time.Now(), memunsafeRadarRefreshStaleAfter())
	if !due {
		return nil
	}
	rejectIf := "online LLM disassembly of every binary; blind/random fuzzing; scanner row treated as proof; imported lead lacks boundary_hypothesis, trusted_field, sink/state sink, required_runtime_artifact, or current source/build provenance; no JSON artifact written"
	required := "fresh memunsafe radar JSON artifact plus imported static leads where every row has structured boundary_hypothesis, pattern_kind, trusted_field, sink or state sink, required_runtime_artifact, and notes saying RE exact leaf before mutation"
	nextCommand := memunsafeRadarRefreshCommand(artifact, required)
	return []yieldNextItem{{
		Kind:             memunsafeRadarKind,
		Priority:         115 + rewardPriority(reward),
		LeadKey:          memunsafeRadarLeadKey,
		RewardCeilingUSD: reward,
		Skill:            "memory-unsafe-radar",
		Stage:            "deterministic-scan",
		NextCommand:      nextCommand,
		Why:              "local macOS memory/state radar refresh due: " + reason + "; scans boundary+field+sink string clusters without online LLM disassembly",
		RequiredArtifact: required,
		RejectIf:         rejectIf,
		Status:           "open",
		StatusNote:       "artifact=" + artifact + "; stale_after=" + memunsafeRadarRefreshStaleAfter().String(),
		OracleContract: &yieldOracleContract{
			Kind:             "deterministic-scan",
			Target:           "macOS system bundles, XPC services, daemons, kexts, QuickLook/Spotlight, Safari/WebKit/Cryptex paths",
			RequiredArtifact: required,
			RejectIf:         rejectIf,
			Oracle:           "./bin/appleworm-mem memunsafe-radar scan -import-static",
			Metric:           "artifact exists and each imported static lead preserves boundary+trusted-field+sink structure with Gate-0 runtime proof requirement",
			SatisfiedBy:      []string{artifact, "data/learning/static_leads.jsonl"},
		},
	}}
}

func memunsafeRadarRefreshDue(path string, now time.Time, staleAfter time.Duration) (bool, string) {
	return memunsafeRadarRefreshDueForBuild(path, now, staleAfter, memunsafeRadarTargetBuild())
}

func memunsafeRadarRefreshDueForBuild(path string, now time.Time, staleAfter time.Duration, currentBuild string) (bool, string) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return true, "artifact missing"
		}
		return true, "artifact stat error: " + err.Error()
	}
	currentBuild = strings.TrimSpace(currentBuild)
	if currentBuild != "" && !strings.EqualFold(currentBuild, "unknown") {
		report, err := readMemunsafeRadarReport(path)
		if err != nil {
			return true, "artifact unreadable: " + err.Error()
		}
		artifactBuild := strings.TrimSpace(report.TargetBuild)
		if artifactBuild == "" {
			return true, "artifact missing target_build"
		}
		if artifactBuild != currentBuild {
			return true, fmt.Sprintf("artifact target_build mismatch: artifact=%s current=%s", artifactBuild, currentBuild)
		}
	}
	age := now.Sub(info.ModTime())
	if age < 0 {
		age = 0
	}
	if age >= staleAfter {
		return true, "artifact stale age=" + age.Truncate(time.Second).String()
	}
	return false, "artifact fresh age=" + age.Truncate(time.Second).String()
}

func memunsafeRadarRefreshCommand(artifact, required string) string {
	lead := memunsafeRadarLeadKey
	surface := "macos-memory-unsafe-radar"
	actionID := "memunsafe-radar-refresh-$(date -u +%Y%m%dT%H%M%SZ)"
	provenance := `"source_rev=$(git rev-parse HEAD 2>/dev/null || echo UNKNOWN);target_build=$(sw_vers -buildVersion 2>/dev/null || echo UNKNOWN);input_sha256=NONE"`
	scan := fmt.Sprintf("./bin/appleworm-mem memunsafe-radar scan -out %s -import-static -limit %d -json",
		shellQuote(artifact), memunsafeRadarDefaultLimit)
	stopRule := "scanner writes a non-empty radar artifact and paired observation records artifact_sha256, otherwise retry-later with exact scan error"
	memoryWrite := fmt.Sprintf("./bin/appleworm-mem observe -lead %s -surface %s -strategy memunsafe-radar -outcome parsed -class memory-safety-codec -method local-string-scan -location memunsafe-radar:refresh -note %s",
		shellQuote(lead),
		shellQuote(surface),
		shellQuote("memunsafe radar refresh completed; imported static leads are eligible for Gate-0 conversion only after exact leaf RE"))
	return fmt.Sprintf("mkdir -p %s && id=%s && prov=%s && ./bin/appleworm-mem workspace -lead %s -surface %s -strategy memunsafe-radar -class memory-unsafe-radar -method deterministic-scan -json && ./bin/appleworm-mem lease -key %s -surface %s -strategy memunsafe-radar -class memory-unsafe-radar -method deterministic-scan -override-new-method && ./bin/appleworm-mem feedback action -id \"$id\" -lead %s -action-type static-audit -boundary %s -target %s -input %s -cheap-filter %s -oracle %s -expected-artifact %s -stop-rule %s -provenance \"$prov\" && %s && artsha=$(shasum -a 256 %s 2>/dev/null | awk '{print $1}') && ./bin/appleworm-mem feedback observation -id \"$id\" -lead %s -outcome runnable -oracle-result %s -artifact %s -failure-class none -next-action extend -provenance \"$prov;artifact_sha256=${artsha:-UNKNOWN}\" -memory-write %s && ./bin/appleworm-mem yield-plan next -n 8 -autonomous",
		shellQuote(filepath.Dir(artifact)),
		actionID,
		provenance,
		shellQuote(lead),
		shellQuote(surface),
		shellQuote(lead),
		shellQuote(surface),
		shellQuote(lead),
		shellQuote("stock macOS local filesystem; scanner only reads bounded bytes"),
		shellQuote("macOS memory/state radar roots"),
		shellQuote("boundary+trusted-field+sink local string clusters"),
		shellQuote("candidate requires boundary, trusted field, and memory sink or Safari/privacy state sink"),
		shellQuote("./bin/appleworm-mem memunsafe-radar scan -import-static"),
		shellQuote(required),
		shellQuote(stopRule),
		scan,
		shellQuote(artifact),
		shellQuote(lead),
		shellQuote("memunsafe radar artifact written and static leads imported or deduped"),
		shellQuote(artifact),
		shellQuote(memoryWrite))
}

func compactMemunsafeRadarStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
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

func sha256HexLocal(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func memunsafeRadarUsage() {
	fmt.Fprint(os.Stderr, `memunsafe-radar commands:
  memunsafe-radar scan [-root PATH]... [-out data/intel/memunsafe_radar_latest.json] [-import-static] [-limit N] [-json]
  memunsafe-radar list [-artifact data/intel/memunsafe_radar_latest.json] [-n N] [-json]
`)
}
