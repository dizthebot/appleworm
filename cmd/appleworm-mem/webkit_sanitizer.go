package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const (
	webKitSanitizerLeadFileName = "webkit_sanitizer_leads.jsonl"
	webKitSanitizerMaxFiles     = 600
	webKitSanitizerMaxBytes     = 8 * 1024 * 1024
)

type webKitSanitizerLead struct {
	Unix           int64                `json:"unix"`
	LeadKey        string               `json:"lead_key"`
	Artifact       string               `json:"artifact"`
	ArtifactSHA256 string               `json:"artifact_sha256"`
	Source         string               `json:"source"`
	SignalClass    string               `json:"signal_class"`
	Process        string               `json:"process"`
	TopFrame       string               `json:"top_frame"`
	VictimClass    string               `json:"victim_class"`
	StockVictim    bool                 `json:"stock_victim"`
	Stage          string               `json:"stage"`
	Status         string               `json:"status"`
	Provenance     string               `json:"provenance"`
	TargetBuild    string               `json:"target_build,omitempty"`
	SourceRev      string               `json:"source_rev,omitempty"`
	Notes          string               `json:"notes,omitempty"`
	DisasmAnchors  []webKitDisasmAnchor `json:"disasm_anchors,omitempty"`
	VariantHints   []webKitVariantHint  `json:"variant_hints,omitempty"`
}

type webKitDisasmAnchor struct {
	Kind             string   `json:"kind"`
	Function         string   `json:"function,omitempty"`
	Pattern          string   `json:"pattern"`
	TrustedField     string   `json:"trusted_field"`
	DisasmSignatures []string `json:"disasm_signatures,omitempty"`
	VariantAxes      []string `json:"variant_axes,omitempty"`
	Why              string   `json:"why"`
}

type webKitVariantHint struct {
	Scope     string `json:"scope"`
	Query     string `json:"query"`
	Rationale string `json:"rationale"`
}

type webKitSanitizerScanOptions struct {
	Roots     []string
	Artifacts []string
	MaxFiles  int
	MaxBytes  int64
	Now       time.Time
}

type webKitSanitizerScanResult struct {
	Scanned             int                   `json:"scanned"`
	Candidates          int                   `json:"candidates"`
	Written             int                   `json:"written"`
	SkippedDuplicate    int                   `json:"skipped_duplicate"`
	SkippedOversize     int                   `json:"skipped_oversize"`
	SkippedUnclassified int                   `json:"skipped_unclassified"`
	Leads               []webKitSanitizerLead `json:"leads,omitempty"`
}

type multiPathFlag []string

func (m *multiPathFlag) String() string {
	if m == nil {
		return ""
	}
	return strings.Join(*m, ",")
}

func (m *multiPathFlag) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	*m = append(*m, value)
	return nil
}

func cmdWebKitLeads(args []string) {
	if len(args) == 0 {
		webkitLeadsUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "scan":
		cmdWebKitLeadsScan(args[1:])
	case "list":
		cmdWebKitLeadsList(args[1:])
	default:
		webkitLeadsUsage()
		os.Exit(2)
	}
}

func cmdWebKitLeadsScan(args []string) {
	fs := flag.NewFlagSet("webkit-leads scan", flag.ExitOnError)
	var roots multiPathFlag
	var artifacts multiPathFlag
	fs.Var(&roots, "root", "directory to scan; may be repeated")
	fs.Var(&artifacts, "artifact", "single artifact to ingest; may be repeated")
	maxFiles := fs.Int("max-files", webKitSanitizerMaxFiles, "maximum candidate files to inspect")
	maxBytes := fs.Int64("max-bytes", webKitSanitizerMaxBytes, "maximum bytes per artifact")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	result, err := scanWebKitSanitizerLeads(webKitSanitizerScanOptions{
		Roots:     roots,
		Artifacts: artifacts,
		MaxFiles:  *maxFiles,
		MaxBytes:  *maxBytes,
		Now:       time.Now(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "webkit-leads scan: %v\n", err)
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(result)
		return
	}
	fmt.Printf("webkit-leads scan: scanned=%d candidates=%d written=%d duplicate=%d oversize=%d unclassified=%d ledger=%s\n",
		result.Scanned, result.Candidates, result.Written, result.SkippedDuplicate, result.SkippedOversize, result.SkippedUnclassified, webKitSanitizerLeadsPath())
	for _, lead := range result.Leads {
		fmt.Printf("- %s source=%s signal=%s victim=%s status=%s artifact=%s\n",
			lead.LeadKey, lead.Source, lead.SignalClass, lead.VictimClass, lead.Status, lead.Artifact)
	}
}

func cmdWebKitLeadsList(args []string) {
	fs := flag.NewFlagSet("webkit-leads list", flag.ExitOnError)
	limit := fs.Int("n", 20, "maximum lead rows")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)
	leads := readWebKitSanitizerLeads()
	sort.SliceStable(leads, func(i, j int) bool {
		return leads[i].Unix > leads[j].Unix
	})
	if *limit > 0 && len(leads) > *limit {
		leads = leads[:*limit]
	}
	if *jsonOut {
		emitJSON(leads)
		return
	}
	if len(leads) == 0 {
		fmt.Println("(no webkit sanitizer leads)")
		return
	}
	for _, lead := range leads {
		fmt.Printf("%s source=%s signal=%s victim=%s stock=%t status=%s stage=%s\n",
			lead.LeadKey, lead.Source, lead.SignalClass, lead.VictimClass, lead.StockVictim, lead.Status, lead.Stage)
		if lead.TopFrame != "" {
			fmt.Printf("  top_frame: %s\n", lead.TopFrame)
		}
		fmt.Printf("  artifact: %s sha256=%s\n", lead.Artifact, shortHash(lead.ArtifactSHA256))
		if len(lead.DisasmAnchors) > 0 {
			a := lead.DisasmAnchors[0]
			fmt.Printf("  disasm: kind=%s function=%s trusted_field=%s\n", a.Kind, firstNonEmpty([]string{a.Function}, "UNKNOWN"), a.TrustedField)
		}
		if len(lead.VariantHints) > 0 {
			v := lead.VariantHints[0]
			fmt.Printf("  variant: scope=%s query=%s\n", v.Scope, v.Query)
		}
	}
}

func webkitLeadsUsage() {
	fmt.Fprint(os.Stderr, `usage:
  appleworm-mem webkit-leads scan [-root PATH]... [-artifact PATH]... [-max-files N] [-max-bytes N] [-json]
  appleworm-mem webkit-leads list [-n N] [-json]
`)
}

func scanWebKitSanitizerLeads(opts webKitSanitizerScanOptions) (webKitSanitizerScanResult, error) {
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = webKitSanitizerMaxFiles
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = webKitSanitizerMaxBytes
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	paths, err := collectWebKitSanitizerArtifacts(opts)
	if err != nil {
		return webKitSanitizerScanResult{}, err
	}
	existing := webKitSanitizerExistingHashes()
	var result webKitSanitizerScanResult
	var toWrite []webKitSanitizerLead
	for _, path := range paths {
		result.Scanned++
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			result.SkippedUnclassified++
			continue
		}
		if info.Size() > opts.MaxBytes {
			result.SkippedOversize++
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) == 0 {
			result.SkippedUnclassified++
			continue
		}
		sum := sha256.Sum256(raw)
		sha := hex.EncodeToString(sum[:])
		if existing[sha] {
			result.SkippedDuplicate++
			continue
		}
		lead, ok := classifyWebKitSanitizerArtifact(path, raw, sha, opts.Now)
		if !ok {
			result.SkippedUnclassified++
			continue
		}
		existing[sha] = true
		result.Candidates++
		toWrite = append(toWrite, lead)
		result.Leads = append(result.Leads, lead)
	}
	if len(toWrite) > 0 {
		if err := appendWebKitSanitizerLeads(toWrite); err != nil {
			return result, err
		}
		result.Written = len(toWrite)
	}
	return result, nil
}

func collectWebKitSanitizerArtifacts(opts webKitSanitizerScanOptions) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		path = expandUserPath(strings.TrimSpace(path))
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for _, path := range opts.Artifacts {
		add(path)
	}
	roots := opts.Roots
	if len(roots) == 0 && len(opts.Artifacts) == 0 {
		roots = defaultWebKitSanitizerRoots()
	}
	for _, root := range roots {
		root = expandUserPath(strings.TrimSpace(root))
		if root == "" {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			add(root)
			continue
		}
		err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if len(out) >= opts.MaxFiles {
				return filepath.SkipAll
			}
			if d.IsDir() {
				name := strings.ToLower(d.Name())
				if strings.HasPrefix(name, ".git") || name == "node_modules" || name == "deriveddata" {
					return filepath.SkipDir
				}
				return nil
			}
			if webKitSanitizerArtifactNameLooksRelevant(path) {
				add(path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func defaultWebKitSanitizerRoots() []string {
	fuzzilliCrashes := "~/fuzzilli-m2/storage/crashes"
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_FUZZILLI_ROOT")); root != "" {
		fuzzilliCrashes = filepath.Join(root, "storage", "crashes")
	}
	return []string{
		fuzzilliCrashes,
		"logs",
		"work/leads",
		"~/Library/Logs/DiagnosticReports",
	}
}

func webKitSanitizerArtifactNameLooksRelevant(path string) bool {
	low := strings.ToLower(filepath.ToSlash(path))
	ext := strings.ToLower(filepath.Ext(low))
	switch ext {
	case ".ips", ".crash", ".log", ".txt", ".trace":
	default:
		return false
	}
	return strings.Contains(low, "webkit") ||
		strings.Contains(low, "webcontent") ||
		strings.Contains(low, "gpu") ||
		strings.Contains(low, "jsc") ||
		strings.Contains(low, "javascriptcore") ||
		strings.Contains(low, "fuzzilli") ||
		strings.Contains(low, "asan") ||
		strings.Contains(low, "tsan") ||
		strings.Contains(low, "race")
}

func classifyWebKitSanitizerArtifact(path string, raw []byte, artifactSHA string, now time.Time) (webKitSanitizerLead, bool) {
	text := string(raw)
	source := classifyWebKitLeadSource(path, text)
	signal := classifyWebKitSignal(text)
	process := extractWebKitProcess(text)
	victim := classifyWebKitVictimClass(process, path, text, source)
	top := extractWebKitTopFrame(text)
	if source == "" || signal == "" {
		return webKitSanitizerLead{}, false
	}
	// REPRL startup deliberately crashes in its own Fuzzilli functions to check
	// the crash oracle. It is not a JavaScriptCore finding.
	if strings.HasPrefix(top, "functionFuzzilli(") || strings.HasPrefix(top, "Fuzzilli::") {
		return webKitSanitizerLead{}, false
	}
	if victim == "unknown" && !webKitTextHasEngineAnchor(path, text, top) {
		return webKitSanitizerLead{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	stock := webKitVictimIsStock(victim) && source == "ips"
	stage, status := webKitLeadStageStatus(source, victim, signal, stock)
	lead := webKitSanitizerLead{
		Unix:           now.Unix(),
		Artifact:       path,
		ArtifactSHA256: artifactSHA,
		Source:         source,
		SignalClass:    signal,
		Process:        process,
		TopFrame:       top,
		VictimClass:    victim,
		StockVictim:    stock,
		Stage:          stage,
		Status:         status,
		TargetBuild:    learning.CurrentBuild(),
		SourceRev:      currentGitHead(),
		Notes:          webKitLeadNotes(source, signal, victim, stock),
	}
	lead.LeadKey = webKitSanitizerLeadKey(lead)
	lead.Provenance = webKitSanitizerProvenance(lead)
	lead.DisasmAnchors = webKitDisasmAnchorsForLead(lead)
	lead.VariantHints = webKitVariantHintsForLead(lead)
	return lead, true
}

func classifyWebKitLeadSource(path, text string) string {
	textLow := strings.ToLower(text)
	pathLow := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(textLow, "threadsanitizer"):
		return "tsan"
	case strings.Contains(textLow, "addresssanitizer"):
		return "asan"
	case strings.Contains(textLow, "fuzzilli") || strings.Contains(pathLow, "fuzzilli"):
		return "fuzzilli"
	case strings.Contains(pathLow, "race-probe") || strings.Contains(textLow, "webkit-race-probe"):
		return "race-probe"
	case sourcePathToken(pathLow, "tsan"):
		return "tsan"
	case sourcePathToken(pathLow, "asan"):
		return "asan"
	case strings.HasSuffix(pathLow, ".ips") || strings.Contains(textLow, `"procname"`) || strings.Contains(textLow, "exception type:"):
		return "ips"
	default:
		return ""
	}
}

func sourcePathToken(path, token string) bool {
	fields := strings.FieldsFunc(filepath.Base(path), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	for _, field := range fields {
		if field == token {
			return true
		}
	}
	return false
}

func classifyWebKitSignal(text string) string {
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "heap-use-after-free") || strings.Contains(low, "use-after-free"):
		return "uaf"
	case strings.Contains(low, "data race") || strings.Contains(low, "threadsanitizer: race"):
		return "data-race"
	case strings.Contains(low, "type confusion") || strings.Contains(low, "bad cell") || strings.Contains(low, "butterfly"):
		return "type-confusion"
	case strings.Contains(low, "heap-buffer-overflow"):
		return "heap-buffer-overflow"
	case strings.Contains(low, "stack-buffer-overflow"):
		return "stack-buffer-overflow"
	case strings.Contains(low, "global-buffer-overflow"):
		return "global-buffer-overflow"
	case strings.Contains(low, "out-of-bounds") || strings.Contains(low, "out of bounds") || strings.Contains(low, "oob"):
		return "oob"
	case strings.Contains(low, "segmentation fault") || strings.Contains(low, "sigsegv") || strings.Contains(low, "sigbus") || strings.Contains(low, "exc_bad_access") || strings.Contains(low, "crashed thread"):
		return "crash"
	default:
		return ""
	}
}

func extractWebKitProcess(text string) string {
	var ipsDoc map[string]any
	if json.Unmarshal([]byte(text), &ipsDoc) == nil {
		for _, key := range []string{"procName", "process", "name", "bundleID"} {
			if v, ok := ipsDoc[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		low := strings.ToLower(line)
		if strings.Contains(low, "com.apple.webkit.webcontent") {
			return "com.apple.WebKit.WebContent"
		}
		if strings.Contains(low, "com.apple.webkit.gpu") || strings.Contains(low, "gpu process") || strings.Contains(low, "gpuprocess") {
			return "com.apple.WebKit.GPU"
		}
		if strings.Contains(low, "com.apple.safari") || strings.HasPrefix(low, "process: safari") || strings.Contains(low, "procname: safari") {
			return "Safari"
		}
		if strings.HasPrefix(low, "process:") || strings.HasPrefix(low, "procname:") {
			fields := strings.SplitN(line, ":", 2)
			if len(fields) == 2 {
				name := strings.Fields(strings.TrimSpace(fields[1]))
				if len(name) > 0 {
					return name[0]
				}
			}
		}
	}
	return ""
}

func classifyWebKitVictimClass(process, path, text, source string) string {
	low := strings.ToLower(strings.Join([]string{process, path, text}, "\n"))
	switch {
	case strings.Contains(low, "com.apple.webkit.webcontent") || strings.Contains(low, "webcontent"):
		return "webcontent"
	case strings.Contains(low, "com.apple.webkit.gpu") || strings.Contains(low, "gpuprocess") || strings.Contains(low, "gpu process"):
		return "gpu-process"
	case strings.Contains(low, "com.apple.safari") || strings.Contains(low, "process: safari") || strings.Contains(low, "procname: safari"):
		return "safari"
	case source == "fuzzilli" || strings.Contains(low, "/jsc") || strings.Contains(low, " jsc ") || strings.Contains(low, "jsc(") || strings.Contains(low, "javascriptcore shell"):
		return "jsc-shell"
	default:
		return "unknown"
	}
}

func webKitVictimIsStock(victim string) bool {
	switch victim {
	case "webcontent", "gpu-process", "safari":
		return true
	default:
		return false
	}
}

func webKitLeadStageStatus(source, victim, signal string, stock bool) (string, string) {
	if victim == "jsc-shell" || source == "fuzzilli" {
		return "browser-repro", "browser-repro-needed"
	}
	if !stock {
		return "stock-repro", "stock-repro-needed"
	}
	switch signal {
	case "uaf", "data-race", "type-confusion", "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		return "primitive-conversion", "stock-victim-crash"
	default:
		return "stock-repro", "stock-victim-crash"
	}
}

func extractWebKitTopFrame(text string) string {
	if frame := extractWebKitTopFrameFromIPSJSON(text); frame != "" {
		return frame
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if frame := extractWebKitFrameFromLine(line); frame != "" {
			return frame
		}
	}
	return ""
}

func extractWebKitTopFrameFromIPSJSON(text string) string {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	for {
		var raw any
		if err := dec.Decode(&raw); err != nil {
			if err == io.EOF {
				return ""
			}
			return ""
		}
		if root, ok := raw.(map[string]any); ok {
			if frame := firstWebKitFrameFromIndexedThread(root, "faultingThread", "crashedThread"); frame != "" {
				return frame
			}
			if frame := firstWebKitFrameFromThreads(root, true); frame != "" {
				return frame
			}
			if frame := firstWebKitFrameFromThreads(root, false); frame != "" {
				return frame
			}
		}
		if frame := firstWebKitFrameFromJSONValue(raw); frame != "" {
			return frame
		}
	}
}

func firstWebKitFrameFromIndexedThread(root map[string]any, keys ...string) string {
	threads, ok := root["threads"].([]any)
	if !ok || len(threads) == 0 {
		return ""
	}
	for _, key := range keys {
		idx, ok := jsonNumberToInt(root[key])
		if !ok || idx < 0 || idx >= len(threads) {
			continue
		}
		thread, ok := threads[idx].(map[string]any)
		if !ok {
			continue
		}
		if frame := firstWebKitFrameFromThread(thread); frame != "" {
			return frame
		}
	}
	return ""
}

func firstWebKitFrameFromThreads(root map[string]any, triggeredOnly bool) string {
	threads, ok := root["threads"].([]any)
	if !ok {
		return ""
	}
	for _, value := range threads {
		thread, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if triggeredOnly && !jsonThreadTriggered(thread) {
			continue
		}
		if frame := firstWebKitFrameFromThread(thread); frame != "" {
			return frame
		}
	}
	return ""
}

func firstWebKitFrameFromThread(thread map[string]any) string {
	frames, ok := thread["frames"].([]any)
	if !ok {
		return ""
	}
	for _, value := range frames {
		frame, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if symbol := webKitFrameSymbolFromMap(frame); symbol != "" {
			return symbol
		}
	}
	return ""
}

func webKitFrameSymbolFromMap(frame map[string]any) string {
	for _, key := range []string{"symbol", "symbolName", "function", "functionName", "name"} {
		value, ok := frame[key].(string)
		if !ok {
			continue
		}
		if symbol := extractWebKitFrameFromLine(value); symbol != "" {
			return symbol
		}
	}
	return ""
}

func jsonThreadTriggered(thread map[string]any) bool {
	for _, key := range []string{"triggered", "crashed", "faulting"} {
		if value, ok := thread[key].(bool); ok && value {
			return true
		}
	}
	return false
}

func jsonNumberToInt(value any) (int, bool) {
	switch v := value.(type) {
	case json.Number:
		i, err := v.Int64()
		return int(i), err == nil
	case float64:
		return int(v), v == float64(int(v))
	case int:
		return v, true
	case string:
		var n json.Number = json.Number(strings.TrimSpace(v))
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func firstWebKitFrameFromJSONValue(value any) string {
	switch node := value.(type) {
	case map[string]any:
		if symbol := webKitFrameSymbolFromMap(node); symbol != "" {
			return symbol
		}
		for _, child := range node {
			if symbol := firstWebKitFrameFromJSONValue(child); symbol != "" {
				return symbol
			}
		}
	case []any:
		for _, child := range node {
			if symbol := firstWebKitFrameFromJSONValue(child); symbol != "" {
				return symbol
			}
		}
	case string:
		return extractWebKitFrameFromLine(node)
	}
	return ""
}

func extractWebKitFrameFromLine(line string) string {
	for _, marker := range []string{"functionFuzzilli(", "Fuzzilli::"} {
		if idx := strings.Index(line, marker); idx >= 0 {
			return cleanWebKitFrame(line[idx:])
		}
	}
	for _, marker := range []string{"WebCore::", "JSC::", "WTF::", "WebKit::", "bmalloc::"} {
		if idx := strings.Index(line, marker); idx >= 0 {
			return cleanWebKitFrame(line[idx:])
		}
	}
	for _, marker := range []string{"__ZN7WebCore", "__ZN3JSC", "__ZN3WTF", "__ZN6WebKit", "__ZN7bmalloc"} {
		if idx := strings.Index(line, marker); idx >= 0 {
			return cleanWebKitFrame(line[idx:])
		}
	}
	return ""
}

func cleanWebKitFrame(frame string) string {
	frame = strings.TrimSpace(frame)
	cutAt := len(frame)
	for _, sep := range []string{" Source/", " at ", " + ", "\t", " [", " ("} {
		if idx := strings.Index(frame, sep); idx >= 0 && idx < cutAt {
			cutAt = idx
		}
	}
	frame = frame[:cutAt]
	frame = strings.Trim(frame, "`'\"")
	if len(frame) > 220 {
		frame = frame[:220]
	}
	return frame
}

func webKitTextHasEngineAnchor(path, text, top string) bool {
	low := strings.ToLower(filepath.ToSlash(path) + "\n" + text + "\n" + top)
	return strings.Contains(low, "webkit") ||
		strings.Contains(low, "webcore") ||
		strings.Contains(low, "javascriptcore") ||
		strings.Contains(low, "jsc::") ||
		strings.Contains(low, "__zn7webcore") ||
		strings.Contains(low, "__zn3jsc")
}

func webKitSanitizerLeadKey(lead webKitSanitizerLead) string {
	parts := []string{"webkit-sanitizer", lead.Source, lead.VictimClass, lead.SignalClass}
	if frame := compactLeadKey(lead.TopFrame); frame != "" {
		parts = append(parts, frame)
	}
	if len(lead.ArtifactSHA256) >= 12 {
		parts = append(parts, lead.ArtifactSHA256[:12])
	}
	return strings.Join(parts, ":")
}

func webKitSanitizerProvenance(lead webKitSanitizerLead) string {
	return strings.Join([]string{
		"source_rev=" + firstNonEmpty([]string{lead.SourceRev}, "UNKNOWN"),
		"target_build=" + firstNonEmpty([]string{lead.TargetBuild}, "UNKNOWN"),
		"artifact_sha256=" + firstNonEmpty([]string{lead.ArtifactSHA256}, "UNKNOWN"),
		"source=" + firstNonEmpty([]string{lead.Source}, "UNKNOWN"),
		"victim_class=" + firstNonEmpty([]string{lead.VictimClass}, "UNKNOWN"),
	}, ";")
}

func webKitLeadNotes(source, signal, victim string, stock bool) string {
	if victim == "jsc-shell" || source == "fuzzilli" {
		return "candidate only: port shell crash to stock Safari/WebContent before any exploitability claim"
	}
	if !stock {
		return "candidate only: sanitizer evidence must reproduce in stock Safari/WebContent/GPU default runtime"
	}
	if signal == "crash" || signal == "unknown" {
		return "stock victim crash seed; root-cause and classify primitive before promotion"
	}
	return "stock victim crash seed; still needs source/disasm root cause, caller frames, and impact conversion"
}

func webKitDisasmAnchorsForLead(lead webKitSanitizerLead) []webKitDisasmAnchor {
	fn := firstNonEmpty([]string{lead.TopFrame}, "unattributed WebKit/JSC frame")
	switch lead.SignalClass {
	case "uaf":
		return []webKitDisasmAnchor{{
			Kind:         "refcount-lifetime-window",
			Function:     fn,
			Pattern:      "free/deref/release or WeakPtr invalidation before a later load/call from the same receiver or backing store",
			TrustedField: "object lifetime/refcount/owner transition reachable from JS, DOM, IPC, or resource decode",
			DisasmSignatures: []string{
				"old/faulting side has release/deref/teardown or async callback before a later ldr/blr/objc_msgSend from the same receiver/backing store",
				"patched side adds WeakPtr, CheckedPtr, RefPtr/protectedThis, ensureProtected, or retain-before-dispatch around the lifetime window",
				"sibling variant lacks that added lifetime guard but preserves the same field load or indirect-call sink",
			},
			VariantAxes: []string{"owner class", "callback/IPC message family", "GC/finalizer path", "detach/teardown ordering", "WebContent-to-GPU handoff"},
			Why:         "UAF leads must identify the exact ownership handoff and the post-free use before mutation or variant expansion",
		}}
	case "data-race":
		return []webKitDisasmAnchor{{
			Kind:         "unlocked-shared-state",
			Function:     fn,
			Pattern:      "two call paths touch the same object field without one lock or thread-affinity guard covering the operation",
			TrustedField: "thread/queue affinity, lock state, shared buffer pointer, or cached graphics state",
			DisasmSignatures: []string{
				"patched side adds WTF::Lock/Locker/LockHolder, os_unfair_lock, pthread_mutex, dispatch_assert_queue, or isMainThread guard",
				"sibling side has matching ldr/str field offsets or buffer pointer use without the covering lock/affinity guard",
				"runtime plan names two attacker-steerable queues/threads that touch the same object or backing store",
			},
			VariantAxes: []string{"shared field offset", "thread/queue pair", "canvas/graphics object family", "GPU IPC resource owner"},
			Why:         "race leads need a named shared field plus two attacker-steerable interleavings before TSan output is useful",
		}}
	case "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		return []webKitDisasmAnchor{{
			Kind:         "trusted-length-index",
			Function:     fn,
			Pattern:      "bounds check uses a decoder/DOM count, length, capacity, byteOffset, or typed-array index that can diverge from storage size",
			TrustedField: "length/count/index/type field from the accepted HTML/JS/resource grammar",
			DisasmSignatures: []string{
				"patched side adds cmp/bounds branch, checked arithmetic helper, or overflow-high-half before allocation/copy/vector access",
				"sibling side preserves arithmetic/copy/allocation/index sink without the added guard signature",
				"mutation keeps HTML/JS/resource grammar lengths self-consistent except the named trusted relation",
			},
			VariantAxes: []string{"decoder type", "length/count field", "index/offset relation", "allocation/copy/vector sink", "sibling ArgumentCoder/resource parser"},
			Why:         "OOB leads must mutate the trusted field structure-preservingly and prove the leaf trusts it",
		}}
	case "type-confusion":
		return []webKitDisasmAnchor{{
			Kind:         "dynamic-type-assumption",
			Function:     fn,
			Pattern:      "unchecked class/cell/map/type tag assumption reaches a cast, vtable call, butterfly access, or decoder downcast",
			TrustedField: "JSCell structure ID, DOM wrapper type, IPC enum, or decoder class tag",
			DisasmSignatures: []string{
				"patched side adds jsDynamicCast/jsCast, StructureID/classInfo/typeInfo, checked downcast, or decoder enum/class validation",
				"sibling side reaches butterfly/vtable/field access, ObjC/C++ virtual call, or ArgumentCoder downcast without the same discriminator",
				"variant search stays within the same runtime type family rather than matching prose or symbol names alone",
			},
			VariantAxes: []string{"JSCell/Structure family", "DOM wrapper class", "IPC enum/class tag", "decoder downcast site", "butterfly or virtual-call sink"},
			Why:         "type-confusion leads need the exact runtime type discriminator and sibling cast sites",
		}}
	default:
		return []webKitDisasmAnchor{{
			Kind:         "faulting-frame-attribution",
			Function:     fn,
			Pattern:      "faulting instruction consumes an attacker-influenced pointer, index, length, or object field",
			TrustedField: "unattributed; derive from source/disassembly before mutation",
			DisasmSignatures: []string{
				"decode the faulting instruction first: ldr/str/copy/allocation/blr/objc_msgSend must consume an attacker-influenced value",
				"only then choose the matching typed pattern family and sibling variant scope",
			},
			VariantAxes: []string{"faulting instruction", "attacker-controlled source field", "caller frame family", "stock victim entrypoint"},
			Why:         "generic crashes are only queueable after attribution to a concrete trusted field",
		}}
	}
}

func webKitVariantHintsForLead(lead webKitSanitizerLead) []webKitVariantHint {
	symbol := firstNonEmpty([]string{lead.TopFrame}, "WebKit/JSC top frame")
	compact := compactLeadKey(symbol)
	if compact == "" {
		compact = "unattributed-webkit-frame"
	}
	var hints []webKitVariantHint
	hints = append(hints, webKitVariantHint{
		Scope:     "source-history",
		Query:     fmt.Sprintf("git -C \"$WEBKIT_SRC\" log -p -S %s -- Source/WebCore Source/WebKit Source/JavaScriptCore", shellQuote(symbol)),
		Rationale: "find recent guard/lifetime/lock changes around the faulting leaf, then diff N-1 vs N for incomplete fixes",
	})
	hints = append(hints, webKitVariantHint{
		Scope:     "sibling-call-sites",
		Query:     fmt.Sprintf("rg -n %s \"$WEBKIT_SRC/Source/WebCore\" \"$WEBKIT_SRC/Source/WebKit\" \"$WEBKIT_SRC/Source/JavaScriptCore\"", shellQuote(symbol)),
		Rationale: "enumerate neighboring call sites and wrappers that may preserve the same trusted-field mistake",
	})
	switch lead.SignalClass {
	case "uaf":
		hints = append(hints, webKitVariantHint{
			Scope:     "lifetime-pattern",
			Query:     "rg -n 'RefPtr<|WeakPtr<|CheckedPtr<|WTFMove|releaseSoon|deref\\(|adoptRef|raw pointer' \"$WEBKIT_SRC/Source\"",
			Rationale: "search for sibling ownership transitions around the same class family and port the trigger to each consumer",
		})
	case "data-race":
		hints = append(hints, webKitVariantHint{
			Scope:     "race-pattern",
			Query:     "rg -n 'Locker<|LockHolder|ASSERT\\(isMainThread|WorkQueue|dispatch\\(|SharedBuffer|IOSurface|ImageBuffer|GraphicsContext' \"$WEBKIT_SRC/Source\"",
			Rationale: "find sibling shared-state paths missing the same lock or thread-affinity guard",
		})
	case "heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow", "oob":
		hints = append(hints, webKitVariantHint{
			Scope:     "bounds-pattern",
			Query:     "rg -n 'byteLength|length\\(|size\\(|capacity\\(|checkedAdd|checkedMultiply|span\\(|Vector<|FixedVector|offset|index' \"$WEBKIT_SRC/Source\"",
			Rationale: "hunt same-family parser/count bugs while preserving accepted container lengths and state",
		})
	case "type-confusion":
		hints = append(hints, webKitVariantHint{
			Scope:     "type-pattern",
			Query:     "rg -n 'jsCast|as[A-Z]|StructureID|classInfo|downcast|is<|dynamicDowncast|decodeObject|ArgumentCoder' \"$WEBKIT_SRC/Source\"",
			Rationale: "hunt sibling unchecked cast/type-tag assumptions reachable from JS, DOM, or IPC",
		})
	}
	hints = append(hints, webKitVariantHint{
		Scope:     "appleworm-variant-key",
		Query:     "lead_family=" + compact,
		Rationale: "dedupe and suppress only on typed artifact hash plus source/build/victim/symbol identity, not prose similarity",
	})
	return hints
}

func readWebKitSanitizerLeads() []webKitSanitizerLead {
	f, err := os.Open(webKitSanitizerLeadsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var rows []webKitSanitizerLead
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var row webKitSanitizerLead
		if json.Unmarshal(sc.Bytes(), &row) == nil && strings.TrimSpace(row.LeadKey) != "" {
			rows = append(rows, row)
		}
	}
	return rows
}

func webKitSanitizerExistingHashes() map[string]bool {
	out := map[string]bool{}
	for _, row := range readWebKitSanitizerLeads() {
		if sha := strings.ToLower(strings.TrimSpace(row.ArtifactSHA256)); sha != "" {
			out[sha] = true
		}
	}
	return out
}

func appendWebKitSanitizerLeads(leads []webKitSanitizerLead) error {
	path := webKitSanitizerLeadsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, lead := range leads {
		if err := enc.Encode(lead); err != nil {
			return err
		}
	}
	return nil
}

func webKitSanitizerLeadsPath() string {
	return filepath.Join(learning.DataRoot(), webKitSanitizerLeadFileName)
}

func expandUserPath(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func shortHash(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 12 {
		return s
	}
	return s[:12]
}
