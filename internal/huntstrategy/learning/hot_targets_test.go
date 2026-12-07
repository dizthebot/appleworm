package learning

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHotTargetsPreferOpenReachableCurrentBuildGap(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tfresh diff\n" +
		"QuickLook\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\tqlmanage -t sample.webarchive\tsame wall\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	RecordOutcome(AttemptResult{
		Surface:  "WebKit WebArchive",
		Strategy: "classswap",
		Outcome:  "rejected",
		Note:     "FAR=0x10 NULL-near read, same parser wall",
		Class:    "type-confusion",
		Method:   "structure-preserving-fuzz",
		Location: "WebKit WebArchive",
	})
	RecordOutcome(AttemptResult{
		Surface:  "WebKit WebArchive",
		Strategy: "classswap",
		Outcome:  "rejected",
		Note:     "FAR=0x11 NULL-near read, same parser wall",
		Class:    "type-confusion",
		Method:   "structure-preserving-fuzz",
		Location: "WebKit WebArchive",
	})

	rows := HotTargets(10)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "AppleJPEG" {
		t.Fatalf("open AppleJPEG target should rank first, got %+v", rows[0])
	}
	var web HotTarget
	for _, r := range rows {
		if r.Target.Parser == "WebKit WebArchive" {
			web = r
		}
	}
	if web.Budget != "blocked" || web.SameWallCount < 2 {
		t.Fatalf("webarchive should be same-wall blocked, got %+v", web)
	}
}

func TestHotTargetsSuppressExactKilledFalsePositive(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"Spotlight Font importer\tmdworker\tFont.mdimporter _SPFontImport_SfntRsrc\tpublic.font\tmemory-safety-codec\tdisasm-diff\tmdimport sample.font\texact killed cell\n" +
		"Spotlight Font importer\tmdworker\tFont.mdimporter _SPFontImport_SfntRsrc\tpublic.opentype-font\tmemory-safety-codec\tdisasm-diff\tmdimport sample.otf\tneighboring format\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	targets := ReachableTargets()
	if len(targets) != 2 {
		t.Fatalf("reachable targets=%d want 2", len(targets))
	}
	killedKey := hotTargetKey(targets[0])
	if err := RecordFalsePositiveClassified(AttemptResult{
		Lead:     "reachable-parser:" + killedKey,
		Surface:  targets[0].Boundary,
		Strategy: "reachable-parser-hot-target",
		Build:    CurrentBuild(),
	}, "numTables@0x04", "count is bounded before use", "input-validated-before-use", 8); err != nil {
		t.Fatal(err)
	}

	rows := HotTargets(10)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.Key == killedKey && row.Budget != "blocked" {
			t.Fatalf("exact killed-fp arm must be blocked: %+v", row)
		}
		if row.Target.Format == "public.opentype-font" && row.Budget != "open" {
			t.Fatalf("neighboring format must remain open: %+v", row)
		}
	}
}

func TestReachableTargetsMapUnknownLLMMethodToDynamicTriage(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Reality handoff\tNovelConsumer\tArbitraryNewParser\tfoo3d\tzero-click-proximity-parser\tgrammar-lifted-shape-probe\topen foo3d with stock consumer\tLLM-discovered parser strategy\tconsumer .ips\tcommpage-user\tNovelConsumer distinct victim\tfresh dynamic row\topen\treality-handoff:arbitrary-new-parser:foo3d\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := ReachableTargets()
	if len(targets) != 1 {
		t.Fatalf("reachable targets=%d want 1: %+v", len(targets), targets)
	}
	if targets[0].Parser != "ArbitraryNewParser" {
		t.Fatalf("parser literal was not preserved: %+v", targets[0])
	}
	if targets[0].Method != DynamicParserTriageMethod {
		t.Fatalf("unknown method normalized to %q, want %q", targets[0].Method, DynamicParserTriageMethod)
	}

	rows := HotTargets(10)
	if len(rows) != 1 {
		t.Fatalf("hot targets=%d want 1: %+v", len(rows), rows)
	}
	if rows[0].Budget != "open" || rows[0].Target.Method != DynamicParserTriageMethod {
		t.Fatalf("dynamic parser row not schedulable through typed triage: %+v", rows[0])
	}
}

func TestReachableTargetsMapUnknownParserClassToGenericParserCoverage(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	fields := []string{
		"Reality handoff",
		"NovelConsumer",
		"ArbitraryNewParser",
		"foo3d",
		"future-parser-grammar",
		"grammar-lifted-shape-probe",
		"open foo3d stock consumer",
		"LLM-discovered parser strategy",
		"consumer .ips",
		"commpage-user",
		"NovelConsumer distinct victim",
		"fresh dynamic row",
		"open",
		"reality-handoff:arbitrary-new-parser:foo3d",
	}
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		strings.Join(fields, "\t") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := ReachableTargets()
	if len(targets) != 1 {
		t.Fatalf("reachable targets=%d, want 1: %+v", len(targets), targets)
	}
	if targets[0].Method != DynamicParserTriageMethod {
		t.Fatalf("unknown method normalized to %q, want %q", targets[0].Method, DynamicParserTriageMethod)
	}
	if targets[0].Class != GenericParserCoverageClass {
		t.Fatalf("unknown parser class normalized to %q, want %q", targets[0].Class, GenericParserCoverageClass)
	}
	rows := HotTargets(10)
	if len(rows) != 1 || rows[0].Budget != "open" {
		t.Fatalf("generic parser row not schedulable: %+v", rows)
	}
}

func TestHotTargetsBlockClosedCurrentBuildDossierAcrossMethodMismatch(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "quicklook_web_archive-webkit_webarchive-webarchive"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook web archive\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\tqlmanage -t sample.webarchive\tclosed exact decoder\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tfresh row\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := CurrentBuild()
	evidence := filepath.Join(info.EvidenceDir, "current_build_"+build+"_decode_gate.txt")
	if err := os.WriteFile(evidence, []byte("single decodeObjectOfClass gate on "+build+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Lead:     key,
		Surface:  "QuickLook web archive",
		Strategy: "build-regression-admission",
		Outcome:  "rejected",
		Class:    "type-confusion",
		Method:   "static-audit",
		Location: "WebCore:LegacyWebArchive::createResourceResponseFromMacArchivedData",
		Evidence: evidence,
		WallLead: true,
		Note:     "hard_wall:primitive=LegacyWebArchive decode gate;flag=not_applicable;failed=singular decodeObjectOfClass gate on " + build + ";alternate=QuickLook and WKWebView consumers;root_cause=no untyped decode path on current build",
	})

	rows := HotTargets(10)
	var web HotTarget
	for _, r := range rows {
		if r.Key == key {
			web = r
			break
		}
	}
	if web.Key == "" {
		t.Fatalf("expected webarchive target in hot target rows: %+v", rows)
	}
	if web.Budget != "blocked" {
		t.Fatalf("closed current-build dossier should block webarchive despite method mismatch: %+v", web)
	}
	if !strings.Contains(strings.Join(web.Reasons, " "), "closed current-build lead dossier") {
		t.Fatalf("blocked row should name closed dossier reason: %+v", web)
	}
}

func TestHotTargetsBlockCanonicalReachableParserAliasDossier(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "smb_mount_server_reply-smbfs_kext_reply_parsers-smb_protocol"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"SMB mount server reply\tkernel_task\tsmbfs kext reply parsers\tsmb protocol\tinteger-overflow\thostile-server-reply\tmount hostile SMB share\tclosed canonical queue lead\n" +
		"SSH pre-auth\tsshd\tSSH KEX parser\tssh protocol\tmemory-safety-codec\tauth-state-machine\tconnect hostile peer\tfresh neighbor\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := LeadWorkspaceForKey("reachable-parser:" + key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"version":1,"lead_key":"reachable-parser:` + key + `","status":"closed","attempt_count":2,"close_reason":"hard_wall current build ` + CurrentBuild() + `"}`
	if err := os.WriteFile(info.ManifestPath, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := HotTargets(10)
	for _, row := range rows {
		if row.Key == key && row.Budget == "open" {
			t.Fatalf("canonical reachable-parser alias closed dossier must block bare hot-target key: %+v", row)
		}
		if row.Target.Parser == "SSH KEX parser" && row.Budget != "open" {
			t.Fatalf("neighbor without a dossier must remain open: %+v", row)
		}
	}
}

func TestHotTargetsBlockClosedRelatedDossierButKeepUnrelatedLeafOpen(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	blockedKey := "disk_image_mount-cdparser_slink-iso9660"
	openKey := "disk_image_mount-cdparser_px-iso9660"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"Disk image mount\tkernel_task\tCdParser slink\tiso9660\tkernel-memory-corruption\tstructure-preserving-fuzz\tattach image\ttyped related terminal leaf\n" +
		"Disk image mount\tkernel_task\tCdParser px\tiso9660\tkernel-memory-corruption\tstructure-preserving-fuzz\tattach image\tdifferent leaf remains actionable\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	writeManifest := func(key, body string) {
		t.Helper()
		info, err := LeadWorkspaceForKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(info.Root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(info.ManifestPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeManifest("reachable-parser:"+blockedKey, `{"version":1,"lead_key":"reachable-parser:`+blockedKey+`","status":"open","related_leads":["yield:apple-cve-related"]}`)
	writeManifest("yield:apple-cve-related", `{"version":1,"lead_key":"yield:apple-cve-related","status":"open","related_leads":["apple-cve-related"]}`)
	writeManifest("apple-cve-related", `{"version":1,"lead_key":"apple-cve-related","status":"closed","class":"kernel-memory-corruption","location":"CdParser slink","attempt_count":3,"close_reason":"hard_wall current build `+CurrentBuild()+`"}`)

	writeManifest("reachable-parser:"+openKey, `{"version":1,"lead_key":"reachable-parser:`+openKey+`","status":"open","related_leads":["apple-cve-other-leaf"]}`)
	writeManifest("apple-cve-other-leaf", `{"version":1,"lead_key":"apple-cve-other-leaf","status":"closed","class":"kernel-memory-corruption","location":"CdParser name","attempt_count":2,"close_reason":"hard_wall current build `+CurrentBuild()+`"}`)

	rows := HotTargets(10)
	for _, row := range rows {
		switch row.Key {
		case blockedKey:
			if row.Budget != "blocked" {
				t.Fatalf("typed related terminal dossier must block the same leaf: %+v", row)
			}
		case openKey:
			if row.Budget != "open" {
				t.Fatalf("related terminal dossier for a different leaf must stay open: %+v", row)
			}
		}
	}
}

func TestHotTargetsBlockSaturatedStableLeadBuildAcrossMethodMismatch(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "spotlight_office_importer-officeimport-docx_xlsx_pptx"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"Spotlight Office importer\tmdworker,mdimport\tOfficeImport\tdocx/xlsx/pptx\tinteger-overflow\tstructure-preserving-fuzz\tmdimport -t sample.xlsx\tstable saturated lead\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tfresh neighboring row\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < stableLeadBuildRejectLimit; i++ {
		Observe(AttemptResult{
			Lead:     key,
			Surface:  "Spotlight Office importer",
			Strategy: "bounded-current-build-leaf-audit",
			Outcome:  "rejected",
			Class:    "integer-overflow",
			Method:   "static-audit",
			Location: "OfficeImport:_directoryConstructAllDirs",
			Build:    CurrentBuild(),
			Note:     "bounded current-build leaf rejected without a primitive",
		})
	}

	rows := HotTargets(10)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "AppleJPEG" {
		t.Fatalf("fresh neighboring target should outrank saturated stable lead, got %+v", rows[0])
	}
	var office HotTarget
	for _, row := range rows {
		if row.Key == key {
			office = row
			break
		}
	}
	if office.Budget != "blocked" || office.SameWallCount < stableLeadBuildRejectLimit {
		t.Fatalf("saturated stable lead/build should be blocked across method mismatch: %+v", office)
	}
	if !strings.Contains(strings.Join(office.Reasons, " "), "stable lead/build rejection budget exhausted") {
		t.Fatalf("blocked row should name stable lead/build saturation: %+v", office)
	}
}

func TestHotTargetsBlockRepeatedTerminalHoldAcrossReachableMethodMismatch(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "screen_sharing___vnc_pre-auth-rfb___vnc___srp_handshake-rfb_srp"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\n" +
		"Screen Sharing / VNC pre-auth\tscreensharingd,AppleVNCServer\tRFB / VNC / SRP handshake\trfb/srp\tmemory-safety-codec / auth-bypass\tauth-state-machine\tconnect hostile VNC client/server\tKnown-walls: pre-auth network daemon verdicts require auth-state-machine audit. Re-audit on build bumps.\tscreensharingd .ips\tcommpage-user\thostile VNC peer -> screensharingd\tdistinct-victim candidate; needs auth-state-machine audit\tbuild-bounded; re-audit on bumps\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tfresh row\t\t\t\t\t\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		RecordOutcome(AttemptResult{
			Lead:     "yield:reachable-parser:" + key,
			Surface:  "Screen Sharing / VNC pre-auth",
			Strategy: "reachable-parser-hot-target",
			Outcome:  "hold",
			Class:    "memory-safety-codec",
			Method:   "static-audit",
			Location: "screensharingd:SendRSAResponsePlainAuthentication",
			Build:    CurrentBuild(),
			Note:     "26A5416b exact-current runtime-positive distinct-victim pre-auth OOB read; all derived field-only/placement axes covered; TARGET_TRIGGER_SENT=0 FLAG_CAPTURED=0 MEMORY_WRITES=NONE; retry only on source/build change or newly derived deterministic sink/placement.",
		})
	}

	rows := HotTargets(10)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Key == key {
		t.Fatalf("terminal no-progress HOLD target should not outrank fresh row: %+v", rows)
	}
	var screen HotTarget
	for _, row := range rows {
		if row.Key == key {
			screen = row
			break
		}
	}
	if screen.Budget != "blocked" || screen.SameWallCount < 2 {
		t.Fatalf("screen sharing terminal HOLD should be budget-blocked, got %+v", screen)
	}
	if !strings.Contains(strings.Join(screen.Reasons, " "), "terminal HOLD/no-progress") {
		t.Fatalf("blocked row should name terminal HOLD/no-progress: %+v", screen)
	}
}

func TestLeadBudgetBlockedRequiresCorroboratingMetadata(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	for i := 0; i < 2; i++ {
		RecordOutcome(AttemptResult{
			Surface:  "WebKit WebArchive",
			Strategy: "classswap",
			Outcome:  "rejected",
			Note:     "FAR=0x10 NULL-near read, same parser wall",
			Class:    "type-confusion",
			Method:   "structure-preserving-fuzz",
			Location: "WebKit WebArchive",
		})
	}

	if _, ok := LeadBudgetBlocked("", "", "type-confusion", "structure-preserving-fuzz", ""); ok {
		t.Fatal("class+method without surface/strategy/location must not block unrelated leases")
	}
	if _, ok := LeadBudgetBlocked("WebArchive", "", "", "", ""); ok {
		t.Fatal("single fuzzy surface match must not block")
	}
	if _, ok := LeadBudgetBlocked("WebArchive", "", "integer-overflow", "", ""); ok {
		t.Fatal("class mismatch must not block")
	}
	if block, ok := LeadBudgetBlocked("WebArchive", "", "type-confusion", "", ""); !ok || block.Count != 2 {
		t.Fatalf("surface+class should block repeated same-wall lead, got ok=%v block=%+v", ok, block)
	}
	if block, ok := LeadBudgetBlocked("", "classswap", "", "structure-preserving-fuzz", "WebKit WebArchive decode"); !ok || block.Count != 2 {
		t.Fatalf("strategy+method+location should block repeated same-wall lead, got ok=%v block=%+v", ok, block)
	}
	if _, ok := LeadBudgetBlocked("WebArchive", "", "", "runtime-trace", ""); ok {
		t.Fatal("method mismatch must not block even when surface matches")
	}
	if _, ok := LeadBudgetBlocked("it", "", "type-confusion", "", ""); ok {
		t.Fatal("short substring surface must not fuzzy-match a broader parser name")
	}
}

func TestLeadBudgetBlockedDoesNotCrossSurfaceOnGenericClassAndMethod(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	for i := 0; i < 2; i++ {
		RecordOutcome(AttemptResult{
			Surface:  "Vision",
			Strategy: "variant-diff",
			Outcome:  "rejected",
			Note:     "pattern_kind=trusted-length-index; trusted_field=delimiter/index cursor versus NSString byte length",
			Class:    "integer-overflow",
			Method:   "static-audit",
			Location: "Vision:variant-diff",
		})
	}

	if _, ok := LeadBudgetBlocked(
		"Bluetooth SDP / bluetoothd",
		"zero-click-scout",
		"integer-overflow",
		"static-audit",
		"/usr/sbin/bluetoothd:SDP data-element decoder",
	); ok {
		t.Fatal("generic class+method overlap must not block an explicitly different surface/location")
	}
}

func TestReachableTargetByKey(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook web archive\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\ttimeout 120 qlmanage -t <sample.webarchive>\tsame-wall inference test\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	for _, key := range []string{
		"quicklook_web_archive-webkit_webarchive-webarchive",
		"reachable-parser:quicklook_web_archive-webkit_webarchive-webarchive",
		"yield:reachable-parser:quicklook_web_archive-webkit_webarchive-webarchive",
	} {
		target, ok := ReachableTargetByKey(key)
		if !ok {
			t.Fatalf("expected emitted hot-target key %q to resolve", key)
		}
		if target.Boundary != "QuickLook web archive" || target.Parser != "WebKit WebArchive" || target.Class != "type-confusion" {
			t.Fatalf("resolved target for %q = %+v", key, target)
		}
	}
	if _, ok := ReachableTargetByKey("missing-target"); ok {
		t.Fatal("unexpected match for missing key")
	}
}

func TestStableLeadBuildRejectCountAcceptsEmittedLeadAliases(t *testing.T) {
	target := ReachableTarget{
		Boundary: "QuickLook web archive",
		Parser:   "WebKit WebArchive",
		Format:   "webarchive",
		Class:    "type-confusion",
	}
	key := hotTargetKey(target)
	events := []OutcomeEvent{
		{Lead: key, Build: "25G83", Class: target.Class, Outcome: "rejected", Surface: target.Boundary, Location: target.Parser},
		{Lead: "reachable-parser:" + key, Build: "25G83", Class: target.Class, Outcome: "rejected", Surface: target.Boundary, Location: target.Parser},
		{Lead: "yield:reachable-parser:" + key, Build: "25G83", Class: target.Class, Outcome: "rejected", Surface: target.Boundary, Location: target.Parser},
	}
	if got := stableLeadBuildRejectCount(key, target, "25G83", events); got != 3 {
		t.Fatalf("reject count=%d want 3 across emitted aliases", got)
	}
}

func TestReachableTargetCoverageKeySeparatesSiblingKeysAndRendering(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Spotlight import\tmdworker_shared\tFont.mdimporter\tlwfn\tmemory-safety-codec\tdisasm-diff\tmdimport sample\tPOST leaf\tmdls-readback\t\tmdimport\t\topen\t_SPFontImport_LWFN:POST-name\n" +
		"Spotlight import\tmdworker_shared\tFont.mdimporter\tlwfn\tmemory-safety-codec\tdisasm-diff\tmdimport sample\tFOND leaf\tmdls-readback\t\tmdimport\t\topen\t_SPFontImport_Suitcase:FOND-name\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := ReachableTargets()
	if len(targets) != 2 {
		t.Fatalf("expected two coverage-key targets, got %d: %+v", len(targets), targets)
	}
	if targets[0].CoverageKey != "_SPFontImport_LWFN:POST-name" {
		t.Fatalf("column 14 coverage key was not parsed: %+v", targets[0])
	}
	firstKey := hotTargetKey(targets[0])
	secondKey := hotTargetKey(targets[1])
	if firstKey == secondKey {
		t.Fatalf("sibling coverage keys must produce distinct hot-target keys: %q", firstKey)
	}

	summary := FormatHotTargetSummary([]HotTarget{{Key: firstKey, Target: targets[0], Budget: "open"}})
	if !strings.Contains(summary, "coverage_key=_SPFontImport_LWFN:POST-name") {
		t.Fatalf("rendered target must expose its coverage key: %s", summary)
	}
}

func TestReachableTargetsModernizeGeneratedSpotlightImporterTrigger(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Spotlight importer\tmdworker,mdimport\tImage.mdimporter\tcom.sgi.sgi-image\tregistered-parser-facet\tinventory-derived-coverage-key\tmdimport -t -d2 <sample for com.sgi.sgi-image>\tgenerated\tmdworker .ips\t\tmdimport -> mdworker\t\topen\tspotlight-importer-uti:com.apple.mdimporter.image:com.sgi.sgi-image\n" +
		"Spotlight importer\tmdworker,mdimport\tCustom.mdimporter\tpublic.data\tmemory-safety-codec\tstructure-preserving-fuzz\tcustom-spotlight-trigger sample.bin\tcurated\n" +
		"QuickLook thumbnails\tqlmanage\tImage.mdimporter\tcom.sgi.sgi-image\tregistered-parser-facet\tinventory-derived-coverage-key\tqlmanage -t sample.sgi\tnot Spotlight\n" +
		"Spotlight importer\tmdworker,mdimport\tImage.mdimporter\tpublic.png\tregistered-parser-facet\tinventory-derived-coverage-key\tmdimport -m -y public.png -u <retained-file-url>\talready modern\tmdworker .ips\t\tmdimport -> mdworker\t\topen\tspotlight-importer-uti:com.apple.mdimporter.image:public.png\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := ReachableTargets()
	if len(targets) != 4 {
		t.Fatalf("targets=%d want 4: %+v", len(targets), targets)
	}
	if got, want := targets[0].Trigger, "mdimport -m -y com.sgi.sgi-image -u <absolute-file-url>"; got != want {
		t.Fatalf("generated Spotlight trigger=%q want %q", got, want)
	}
	if got := targets[1].Trigger; got != "custom-spotlight-trigger sample.bin" {
		t.Fatalf("curated Spotlight trigger changed: %q", got)
	}
	if got := targets[2].Trigger; got != "qlmanage -t sample.sgi" {
		t.Fatalf("non-Spotlight trigger changed: %q", got)
	}
	if got := targets[3].Trigger; got != "mdimport -m -y public.png -u <retained-file-url>" {
		t.Fatalf("already-modern generated trigger changed: %q", got)
	}
}

func TestCoverageKeyPreventsSiblingCoverageEventAndWallMatches(t *testing.T) {
	base := ReachableTarget{
		Boundary: "Spotlight import",
		Process:  "mdworker_shared",
		Parser:   "Font.mdimporter",
		Format:   "lwfn",
		Class:    "memory-safety-codec",
		Method:   "disasm-diff",
	}
	lwfn := base
	lwfn.CoverageKey = "_SPFontImport_LWFN:POST-name"
	suitcase := base
	suitcase.CoverageKey = "_SPFontImport_Suitcase:FOND-name"

	cell := CoverageCell{
		Class:    base.Class,
		Method:   base.Method,
		Location: "Font.mdimporter _SPFontImport_LWFN:POST-name",
	}
	if !targetMatchesCell(lwfn, cell) {
		t.Fatal("coverage cell with the exact key must match its leaf")
	}
	if targetMatchesCell(suitcase, cell) {
		t.Fatal("coverage cell for one leaf must not cover a sibling leaf")
	}

	event := OutcomeEvent{
		Class:    base.Class,
		Method:   base.Method,
		Surface:  "Font.mdimporter",
		Location: "_SPFontImport_LWFN:POST-name",
	}
	if !targetMatchesEvent(lwfn, event) {
		t.Fatal("event with the exact key must match its leaf")
	}
	if targetMatchesEvent(suitcase, event) {
		t.Fatal("event for one leaf must not count against a sibling leaf")
	}

	wall := LeadBudgetBlock{
		Surface:  "Font.mdimporter",
		Location: "_SPFontImport_LWFN:POST-name",
	}
	if !targetMatchesBudget(lwfn, wall) {
		t.Fatal("wall with the exact key must match its leaf")
	}
	if targetMatchesBudget(suitcase, wall) {
		t.Fatal("wall for one leaf must not block a sibling leaf")
	}

	legacy := base
	if !targetMatchesCell(legacy, cell) || !targetMatchesEvent(legacy, event) || !targetMatchesBudget(legacy, wall) {
		t.Fatal("rows without coverage keys must preserve legacy fuzzy matching")
	}
}

func TestReachableTargetsClassInferenceIgnoresNote(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook\tHydraRenderingService\tNeutralParser\tneutral\t\tstructure-preserving-fuzz\tqlmanage -t sample.usd\tHydra USD arcs and future memory-safety-codec direction\n" +
		"QuickLook\tHydraRenderingService\tFDA file read\tneutral\t\tstructure-preserving-fuzz\tqlmanage -t sample.usd\tHydra USD memory-safety-codec future direction\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := ReachableTargets()
	if len(rows) != 2 {
		t.Fatalf("reachable rows=%d want 2", len(rows))
	}
	if rows[0].Class != "" {
		t.Fatalf("class inferred from note=%q, want empty", rows[0].Class)
	}
	if rows[1].Class != "file-read/traversal" {
		t.Fatalf("class=%q want file-read/traversal", rows[1].Class)
	}
}

func TestHotTargetsUseReadinessMetadataInsteadOfBoundaryName(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\n" +
		"QuickLook thumbnails\tqlmanage\tParserA\ta\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.a\tlegacy row without readiness metadata\t\t\t\t\t\n" +
		"Mail attachment\tmaild\tParserB\tb\tmemory-safety-codec\tstructure-preserving-fuzz\topen sample.b\t0-click attachment path\tcrash .ips watcher\tcommpage-user\tmaild distinct-victim runner\tdistinct-victim verified\t\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := HotTargets(2)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "ParserB" {
		t.Fatalf("readiness metadata should outrank boundary name, got first row %+v", rows[0])
	}
	if rows[0].Readiness <= rows[1].Readiness {
		t.Fatalf("expected ParserB readiness > ParserA, got %+v", rows)
	}
	if rows[0].RequiredArtifact != "FLAG_CAPTURED evidence" {
		t.Fatalf("target flag metadata should set required artifact, got %q", rows[0].RequiredArtifact)
	}
}

func TestHotTargetsDemoteSelfHarnessReadiness(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\n" +
		"Generic parser\tvictimd\tParserA\ta\tmemory-safety-codec\tstructure-preserving-fuzz\topen sample.a\tself-harness same-process simulated proof\tcrash .ips watcher\t\tvictimd runner\tsame-process self-harness\t\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	rows := HotTargets(1)
	if len(rows) != 1 {
		t.Fatalf("hot targets=%d want 1: %+v", len(rows), rows)
	}
	if rows[0].Budget != "needs-boundary" {
		t.Fatalf("self-harness metadata should require boundary conversion, got %+v", rows[0])
	}
}

func TestLeadBudgetBlocksRepeatedRejectedFingerprint(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < 2; i++ {
		RecordOutcome(AttemptResult{
			Surface:  "imageio-heic",
			Strategy: "grid-canvas-dimprod",
			Outcome:  "rejected",
			Note:     "grid canvas alloc is 64-bit safe at 0x1234",
			Class:    "integer-overflow",
			Method:   "disasm-diff",
			Location: "ImageIO:HEIFReadPlugin",
		})
	}
	blocks := LeadBudgetBlocks(10)
	if len(blocks) != 1 {
		t.Fatalf("blocks=%d want 1: %+v", len(blocks), blocks)
	}
	if blocks[0].Count != 2 || blocks[0].Surface != "imageio-heic" {
		t.Fatalf("bad block: %+v", blocks[0])
	}
}

func TestLeadBudgetProseBlockClearsOnProgress(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	write := func(outcome string) {
		RecordOutcome(AttemptResult{
			Lead: "imageio-heic-one", Surface: "imageio-heic", Strategy: "grid-canvas-dimprod",
			Outcome: outcome, Note: "grid canvas alloc is 64-bit safe at 0x1234",
			Class: "integer-overflow", Method: "disasm-diff", Location: "ImageIO:HEIFReadPlugin",
			Build: "26A434",
		})
	}
	write("rejected")
	write("rejected")
	if _, ok := LeadBudgetBlocked("imageio-heic", "grid-canvas-dimprod", "integer-overflow", "disasm-diff", "ImageIO:HEIFReadPlugin"); !ok {
		t.Fatal("repeated rejected root cause should block before new evidence")
	}
	write("crashed")
	if block, ok := LeadBudgetBlocked("imageio-heic", "grid-canvas-dimprod", "integer-overflow", "disasm-diff", "ImageIO:HEIFReadPlugin"); ok {
		t.Fatalf("later runtime progress must clear the old prose block: %+v", block)
	}
}

func TestLeadBudgetProseProgressKeepsSiblingLeadWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	write := func(lead, outcome string) {
		RecordOutcome(AttemptResult{
			Lead: lead, Surface: "imageio-heic", Strategy: "grid-canvas-dimprod",
			Outcome: outcome, Note: "same root cause", Class: "integer-overflow",
			Method: "disasm-diff", Location: "ImageIO:HEIFReadPlugin", Build: "26A434",
		})
	}
	write("lead-a", "rejected")
	write("lead-a", "rejected")
	write("lead-b", "rejected")
	write("lead-b", "rejected")
	write("lead-a", "crashed")
	blocks := LeadBudgetBlocks(0)
	if len(blocks) != 1 || blocks[0].Count != 2 {
		t.Fatalf("sibling lead's repeated wall must remain after lead-a progress: %+v", blocks)
	}
}

func TestLeadBudgetBlocksTypedNoProgressDespiteDistinctNotes(t *testing.T) {
	// 2026-10-17 regression: the prose-fingerprint grouping split every re-tread into its own Count=1
	// group, so the hunter never throttled a lead it held/rejected with varied wording. The typed
	// per-lead/build pass must block after leadBudgetNoProgressThreshold non-progress outcomes.
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < leadBudgetNoProgressThreshold; i++ {
		RecordOutcome(AttemptResult{
			Surface:  "spotlight-importer",
			Strategy: "reachable-parser-hot-target",
			Outcome:  "hold",
			Note:     fmt.Sprintf("attempt %d: distinct wording, different wall each time %d", i, i*7919),
			Class:    "memory-safety-codec",
			Method:   "llm-triage",
			Location: "Spotlight:mdimporter",
			Build:    "26A434",
		})
	}
	blk, ok := LeadBudgetBlocked("spotlight-importer", "reachable-parser-hot-target", "memory-safety-codec", "llm-triage", "Spotlight:mdimporter")
	if !ok {
		t.Fatalf("lead with %d distinct-note holds must be blocked; blocks=%+v", leadBudgetNoProgressThreshold, LeadBudgetBlocks(20))
	}
	if blk.Count < leadBudgetNoProgressThreshold {
		t.Fatalf("typed block count=%d want >= %d: %+v", blk.Count, leadBudgetNoProgressThreshold, blk)
	}
}

func TestLeadBudgetTypedNoProgressIgnoresStrategyTextChurn(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < leadBudgetNoProgressThreshold; i++ {
		RecordOutcome(AttemptResult{
			Lead: "same-parser-lead", Surface: "sample-parser",
			Strategy: fmt.Sprintf("bounded-review-cycle-%d", i), Outcome: "hold",
			Note: fmt.Sprintf("different observation %d", i), Class: "parser-memory-safety",
			Method: "static-audit", Location: "Sample:decode", Build: "26A434",
		})
	}
	for _, block := range LeadBudgetBlocks(0) {
		if block.Fingerprint == "typed-no-progress" && block.Count >= leadBudgetNoProgressThreshold {
			return
		}
	}
	t.Fatal("strategy wording split a single lead's typed no-progress streak")
}

func TestLeadBudgetTypedNoProgressBindsExactLeaseLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < leadBudgetNoProgressThreshold; i++ {
		RecordOutcome(AttemptResult{
			Lead: "lead-a", Surface: "sample-parser", Strategy: fmt.Sprintf("review-%d", i),
			Outcome: "hold", Note: fmt.Sprintf("observation %d", i), Class: "parser-memory-safety",
			Method: "static-audit", Location: "Sample:decode", Build: "26A434",
		})
	}
	if _, ok := LeadBudgetBlockedForLead("lead-a", "sample-parser", "new-review", "parser-memory-safety", "static-audit", "Sample:decode", ""); !ok {
		t.Fatal("the same lead must be blocked across strategy text changes")
	}
	if block, ok := LeadBudgetBlockedForLead("lead-b", "sample-parser", "new-review", "parser-memory-safety", "static-audit", "Sample:decode", ""); ok {
		t.Fatalf("sibling lead inherited another lead's block: %+v", block)
	}
	if block, ok := LeadBudgetBlockedForLead("lead-a", "sample-parser", "new-review", "parser-memory-safety", "runtime-trace", "Sample:decode", ""); ok {
		t.Fatalf("new typed method should admit a fresh attempt: %+v", block)
	}
}

func TestLeadBudgetTypedNoProgressExcludesPreTargetAndBuildBump(t *testing.T) {
	// A pre-target-blocked hold is an infra wait, not a re-tread, and a build bump is a fresh surface:
	// neither must accrue toward the no-progress wall.
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < leadBudgetNoProgressThreshold+2; i++ {
		RecordOutcome(AttemptResult{
			Surface: "srvsvc", Strategy: "ndr-fuzz", Outcome: "hold",
			Note: fmt.Sprintf("prereq missing %d", i), Class: "memory-safety", Method: "disasm-diff",
			Location: "rpcsvchost:mdssvc", Build: "26A434",
			PreTargetBlocked: true, PreTargetBlockedSet: true,
		})
	}
	if _, ok := LeadBudgetBlocked("srvsvc", "ndr-fuzz", "memory-safety", "disasm-diff", "rpcsvchost:mdssvc"); ok {
		t.Fatalf("pre-target-blocked holds must not form a no-progress wall: %+v", LeadBudgetBlocks(20))
	}
	// Holds (which the prose pass skips) split across a build bump: my typed key includes build, so
	// neither build's streak reaches the threshold and nothing blocks.
	SetDataRoot(t.TempDir())
	for i := 0; i < leadBudgetNoProgressThreshold+2; i++ {
		build := "26A434"
		if i%2 == 0 {
			build = "26A428"
		}
		RecordOutcome(AttemptResult{
			Surface: "webcore", Strategy: "variant-diff", Outcome: "hold",
			Note: fmt.Sprintf("generic interim note alpha bravo %d", i), Class: "type-confusion", Method: "variant-diff",
			Location: "WebCore:x", Build: build,
		})
	}
	if _, ok := LeadBudgetBlocked("webcore", "variant-diff", "type-confusion", "variant-diff", "WebCore:x"); ok {
		t.Fatalf("holds split across a build bump must not block: %+v", LeadBudgetBlocks(20))
	}
}

func TestLeadBudgetTypedNoProgressResetsAfterProgress(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	write := func(outcome string, i int) {
		RecordOutcome(AttemptResult{
			Lead: "lead-streak-reset", Surface: "spotlight-importer", Strategy: "typed-budget-reset",
			Outcome: outcome, Note: fmt.Sprintf("unique observation %d", i),
			Class: "memory-safety-codec", Method: "runtime-trace", Location: "Spotlight:mdimporter", Build: "26A434",
		})
	}
	for i := 0; i < leadBudgetNoProgressThreshold; i++ {
		write("hold", i)
	}
	if _, ok := LeadBudgetBlocked("spotlight-importer", "typed-budget-reset", "memory-safety-codec", "runtime-trace", "Spotlight:mdimporter"); !ok {
		t.Fatal("five holds should block")
	}
	write("crashed", 100)
	for i := 0; i < leadBudgetNoProgressThreshold-1; i++ {
		write("hold", 200+i)
	}
	if block, ok := LeadBudgetBlocked("spotlight-importer", "typed-budget-reset", "memory-safety-codec", "runtime-trace", "Spotlight:mdimporter"); ok {
		t.Fatalf("progress must reset the hold streak; block=%+v", block)
	}
	write("hold", 300)
	if _, ok := LeadBudgetBlocked("spotlight-importer", "typed-budget-reset", "memory-safety-codec", "runtime-trace", "Spotlight:mdimporter"); !ok {
		t.Fatal("five new holds should block again")
	}
}

func TestLeadBudgetTypedNoProgressKeepsDistinctLeadsSeparate(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")
	for i := 0; i < leadBudgetNoProgressThreshold-1; i++ {
		for _, lead := range []string{"lead-a", "lead-b"} {
			RecordOutcome(AttemptResult{
				Lead: lead, Surface: "spotlight-importer", Strategy: "typed-budget-separation",
				Outcome: "hold", Note: fmt.Sprintf("%s unique %d", lead, i),
				Class: "memory-safety-codec", Method: "runtime-trace", Location: "Spotlight:mdimporter", Build: "26A434",
			})
		}
	}
	if block, ok := LeadBudgetBlocked("spotlight-importer", "typed-budget-separation", "memory-safety-codec", "runtime-trace", "Spotlight:mdimporter"); ok {
		t.Fatalf("two leads below threshold must not combine: %+v", block)
	}
}

func TestLeadBudgetTypedNoProgressCountsParsedAndKilledFP(t *testing.T) {
	for _, outcome := range []string{"parsed", "killed-fp"} {
		t.Run(outcome, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			defer SetDataRoot("data/learning")
			for i := 0; i < leadBudgetNoProgressThreshold; i++ {
				RecordOutcome(AttemptResult{
					Lead: "lead-typed-no-progress", Surface: "sample-parser", Strategy: "bounded-review",
					Outcome: outcome, Note: fmt.Sprintf("distinct note %d", i),
					Class: "parser-memory-safety", Method: "static-audit", Location: "Sample:decode", Build: "26A434",
				})
			}
			if block, ok := LeadBudgetBlocked("sample-parser", "bounded-review", "parser-memory-safety", "static-audit", "Sample:decode"); !ok || block.Count < leadBudgetNoProgressThreshold {
				t.Fatalf("%s streak must block: block=%+v ok=%v", outcome, block, ok)
			}
		})
	}
}

func TestHotTargetsPenalizeRepeatedNonPayingStrategy(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook\tqlmanage\tAppleJPEG\tjpeg\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tstale arm\n" +
		"QuickLook\tqlmanage\tCoreGraphics PNG\tpng\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.png\tfresh arm\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		UpdateStrategy("AppleJPEG", "structure-preserving-fuzz", 0, false)
	}

	rows := HotTargets(2)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "CoreGraphics PNG" {
		t.Fatalf("non-paying strategy was not penalized; first target=%s rows=%+v", rows[0].Target.Parser, rows)
	}
	if rows[1].Target.Parser != "AppleJPEG" || rows[1].Score >= rows[0].Score {
		t.Fatalf("AppleJPEG should be de-ranked after repeated non-paying strategy: %+v", rows)
	}
}

func TestHotTargetsPromoteCallerParameterGeometryDespiteRetiredFileOnlyFuzz(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Legacy thumbnailing\tpreviewd\tLegacyBitmap PNG\tpng\tmemory-safety-codec\tstructure-preserving-fuzz\tpreview sample.png\tretired file-only corpus lane\tvictim .ips\tcommpage-user\tpreviewd\tneeds fresh run\t\tlegacybitmap:file-only:png\n" +
		"Document render materialization\tpreviewd\tVectorCanvas destination geometry\tvector render\trender-materialization\tcaller-parameter-geometry\tforce full render with dstWidth/dstHeight/rowBytes/maxPixelSize sweep\tcaller API geometry, not file-only fuzzing\trender leaf crash .ips or render-buffer readback\tcommpage-user\tattacker file + stock caller geometry -> renderer consumer\tuncovered lane; needs disasm anchor\topen\tcaller-parameter-geometry:render-dest\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	RecordCoverage(
		"memory-safety-codec",
		"structure-preserving-fuzz",
		"LegacyBitmap:CreateObject",
		CurrentBuild(),
		"parsed",
		false,
		"",
		"retired corpus covered only file-resident container fields",
		100,
	)
	for i := 0; i < 6; i++ {
		UpdateStrategy("LegacyBitmap", "structure-preserving-fuzz", 0, false)
	}

	rows := HotTargets(2)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "VectorCanvas destination geometry" {
		t.Fatalf("caller-parameter lane should outrank retired file-only fuzz history, got %+v", rows)
	}
	if rows[0].Budget != "open" || rows[0].Target.Class != RenderMaterializationCoverageClass || rows[0].Target.Method != "caller-parameter-geometry" {
		t.Fatalf("caller-parameter geometry row must remain a distinct open method, got %+v", rows[0])
	}
	if !strings.Contains(strings.Join(rows[0].Reasons, " "), "caller-parameter geometry coverage") {
		t.Fatalf("caller-parameter row should carry caller-parameter readiness reason: %+v", rows[0])
	}
}

func TestHotTargetsPromoteRenderMaterializationDespiteRetiredFileOnlyFuzz(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Legacy thumbnailing\tpreviewd\tLegacyBitmap PNG\tpng\tmemory-safety-codec\tstructure-preserving-fuzz\tpreview sample.png\tretired file-only corpus lane\tvictim .ips\tcommpage-user\tpreviewd\tneeds fresh run\t\tlegacybitmap:file-only:png\n" +
		"Font glyph render\tpreviewd\tCoreText glyph outline rasterizer\tfont/glyph render\trender-materialization\trender-materialization\tforce CTFontDrawGlyphs on extreme outlines/transforms\tpost-parse glyph materialization, not file-only fuzzing\tglyph renderer .ips or render-buffer readback\tcommpage-user\tattacker font + stock glyph render -> CoreText consumer\tuncovered lane; needs materialization proof\topen\tcoretext-glyph-rasterizer:font-glyph\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	RecordCoverage(
		"memory-safety-codec",
		"structure-preserving-fuzz",
		"LegacyBitmap:CreateObject",
		CurrentBuild(),
		"parsed",
		false,
		"",
		"retired corpus covered only file-resident container fields",
		100,
	)
	for i := 0; i < 6; i++ {
		UpdateStrategy("LegacyBitmap", "structure-preserving-fuzz", 0, false)
	}

	rows := HotTargets(2)
	if len(rows) != 2 {
		t.Fatalf("hot targets=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].Target.Parser != "CoreText glyph outline rasterizer" {
		t.Fatalf("render materialization did not outrank old file-only fuzz: %+v", rows)
	}
	if rows[0].Budget != "open" || rows[0].Target.Class != RenderMaterializationCoverageClass || rows[0].Target.Method != RenderMaterializationMethod {
		t.Fatalf("render materialization target classified wrong: %+v", rows[0])
	}
	if !strings.Contains(strings.Join(rows[0].Reasons, " "), "render materialization coverage") {
		t.Fatalf("render materialization row missing readiness reason: %+v", rows[0])
	}
}

func TestRenderMaterializationIsMemcorruptScoringClass(t *testing.T) {
	if !isMemcorruptClass(RenderMaterializationCoverageClass) {
		t.Fatal("render-materialization must keep the memcorrupt negative-bandit floor")
	}
}

// RED-before-fix: the exact reproduced defect. A lead whose dossier is CLOSED with a
// hard_wall close_reason naming an OLDER build was served as a fresh budget=open row
// once the host build moved, discarding every prior attempt.
// Live repro (2026-09-01): quicklook_thumbnails-applejpeg-jpeg_jfif, status=closed,
// attempt_count=24, close_reason on 26A5388g, ranked #1 at score 278 budget=open on
// host build 26A5425a.
func TestHotTargetsBuildBoundClosedDossierFromOlderBuild(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "quicklook_thumbnails-applejpeg-jpeg_jfif"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg/jfif\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tclosed on an older build\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A sentinel build that is deliberately NOT CurrentBuild() and shares no substring
	// with it: the wall was proven on a build the host has since moved off.
	closedBuild := "00Z000z-prior-build"
	if strings.Contains(strings.ToLower(closedBuild), strings.ToLower(CurrentBuild())) ||
		strings.Contains(strings.ToLower(CurrentBuild()), strings.ToLower(closedBuild)) {
		t.Fatalf("fixture sentinel build %q collides with CurrentBuild()=%q", closedBuild, CurrentBuild())
	}
	evidence := filepath.Join(info.EvidenceDir, "cycle-93-current-build-leaves.txt")
	if err := os.WriteFile(evidence, []byte("bounded leaves on "+closedBuild+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Lead:     key,
		Surface:  "QuickLook thumbnails",
		Strategy: "queue-admission-audit",
		Outcome:  "rejected",
		Class:    "memory-safety-codec",
		Method:   "static-audit",
		Location: "AppleJPEG:aj_read_sof@+0x1700",
		Evidence: evidence,
		WallLead: true,
		Note:     "hard_wall:primitive=AppleJPEG JFIF trusted length/count OOB candidate;flag=not_applicable;failed=" + closedBuild + " conversion bounded at aj_read_sof;alternate=marker/table, entropy, restart shaping;root_cause=all attacker-controlled counts and strides are cross-checked before allocation",
	})

	var row HotTarget
	for _, r := range HotTargets(10) {
		if r.Key == key {
			row = r
			break
		}
	}
	if row.Key == "" {
		t.Fatalf("expected applejpeg target in hot target rows")
	}
	if row.Budget == "open" {
		t.Fatalf("closed dossier from an older build must not be served as a fresh open row: %+v", row)
	}
	if row.Budget != closedLeadDossierBuildBoundedToken {
		t.Fatalf("budget=%q, want %q: %+v", row.Budget, closedLeadDossierBuildBoundedToken, row)
	}
	if !strings.Contains(strings.Join(row.Reasons, " "), "build-bounded closed lead dossier") {
		t.Fatalf("row must name the build-bounded closed dossier reason: %+v", row)
	}
	if row.SameWallCount < 1 {
		t.Fatalf("row must carry the prior attempt count from the closed dossier: %+v", row)
	}
}

// Opposite edge 1 (must still BLOCK): a dossier closed ON the current build keeps the
// full same-build penalty and budget=blocked. The build-bounded path must not weaken it.
func TestHotTargetsKeepFullBlockForCurrentBuildClosedDossier(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	key := "quicklook_thumbnails-applejpeg-jpeg_jfif"
	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg/jfif\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tclosed on the current build\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := CurrentBuild()
	evidence := filepath.Join(info.EvidenceDir, "current_build_"+build+"_leaves.txt")
	if err := os.WriteFile(evidence, []byte("bounded leaves on "+build+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Lead:     key,
		Surface:  "QuickLook thumbnails",
		Strategy: "queue-admission-audit",
		Outcome:  "rejected",
		Class:    "memory-safety-codec",
		Method:   "static-audit",
		Location: "AppleJPEG:aj_read_sof@+0x1700",
		Evidence: evidence,
		WallLead: true,
		Note:     "hard_wall:primitive=AppleJPEG JFIF trusted length/count OOB candidate;flag=not_applicable;failed=" + build + " conversion bounded at aj_read_sof;alternate=marker/table shaping;root_cause=counts cross-checked before allocation",
	})

	var row HotTarget
	for _, r := range HotTargets(10) {
		if r.Key == key {
			row = r
			break
		}
	}
	if row.Key == "" {
		t.Fatalf("expected applejpeg target in hot target rows")
	}
	if row.Budget != closedLeadDossierBudgetToken {
		t.Fatalf("current-build closed dossier must stay budget=%q, got %q: %+v", closedLeadDossierBudgetToken, row.Budget, row)
	}
	if !strings.Contains(strings.Join(row.Reasons, " "), "closed current-build lead dossier") {
		t.Fatalf("row must keep the current-build closed dossier reason: %+v", row)
	}
}

// Opposite edge 2 (must still be OPEN): a lead with no closed dossier is a genuinely
// fresh row and must keep budget=open. This is the false-negative guard -- the gate is
// not allowed to bury uncovered leads.
func TestHotTargetsKeepOpenBudgetWithoutClosedDossier(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook thumbnails\tqlmanage\tAppleJPEG\tjpeg/jfif\tmemory-safety-codec\tstructure-preserving-fuzz\tqlmanage -t sample.jpg\tno dossier at all\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	var row HotTarget
	for _, r := range HotTargets(10) {
		if r.Key == "quicklook_thumbnails-applejpeg-jpeg_jfif" {
			row = r
			break
		}
	}
	if row.Key == "" {
		t.Fatalf("expected applejpeg target in hot target rows")
	}
	if row.Budget != "open" {
		t.Fatalf("a lead with no closed dossier must stay budget=open, got %q: %+v", row.Budget, row)
	}
	if strings.Contains(strings.Join(row.Reasons, " "), "closed lead dossier") {
		t.Fatalf("fresh row must not carry any closed-dossier reason: %+v", row)
	}
}

// TestTerminalHoldSparedByTypedExfilSink pins the structural fix for the recurring
// OOB-read miss: a HOLD whose note trips every terminal-no-progress substring must
// still be spared from the fold when it carries a typed distinct-victim exfil sink,
// because an OOB read with a declared channel is a submission-class lead, not
// no-progress (AGENTS.md OOB-read priority rule). Unset/"none" fail closed so the
// prose-driven fold keeps working when no channel is asserted.
func TestTerminalHoldSparedByTypedExfilSink(t *testing.T) {
	base := OutcomeEvent{
		Outcome: "hold",
		Note: "distinct-victim OOB read; TARGET_TRIGGER_SENT=0; no ips/exfil/write/flag; " +
			"all deterministic axes covered; retry only on source/build; sink/placement enumerated",
	}
	if !terminalNoProgressHoldEvent(base) {
		t.Fatalf("baseline: a HOLD with no asserted exfil sink must still fold as terminal-no-progress")
	}
	withSink := base
	withSink.ExfilSink = ExfilSinkReencodedDerivativePixel
	if terminalNoProgressHoldEvent(withSink) {
		t.Fatalf("OOB-read HOLD with ExfilSink=%q must not be auto-folded as terminal-no-progress", withSink.ExfilSink)
	}
	withNone := base
	withNone.ExfilSink = ExfilSinkNone
	if !terminalNoProgressHoldEvent(withNone) {
		t.Fatalf("ExfilSink=none means the channel was enumerated and ruled out; the fold must still fire")
	}
}

// TestLowSensitivityLeakFoldsDespiteExfilSink pins the leak-sensitivity oracle: a real exfil sink
// normally spares an OOB-read HOLD from the fold, but once the leaked bytes are inspected and
// asserted low-sensitivity (no pointers/creds/cross-user data), the leak is Tier-D/NEG and must be
// allowed to fold. Submission-worthy sensitivities keep the spare; unset/unknown fails open.
// Regression: AIFF/mdworker_shared 1789714494 — genuine 60KB non-loopback leak, but AI feature JSON
// via a CFString channel that cannot carry pointers.
func TestLowSensitivityLeakFoldsDespiteExfilSink(t *testing.T) {
	base := OutcomeEvent{
		Outcome:   "hold",
		ExfilSink: ExfilSinkReencodedDerivativePixel,
		Note: "distinct-victim OOB read; TARGET_TRIGGER_SENT=0; no ips/exfil/write/flag; " +
			"all deterministic axes covered; retry only on source/build; sink/placement enumerated",
	}
	if terminalNoProgressHoldEvent(base) {
		t.Fatalf("real exfil sink with no sensitivity verdict must stay spared (fail open)")
	}
	low := base
	low.LeakSensitivity = LeakSensitivityLow
	if !terminalNoProgressHoldEvent(low) {
		t.Fatalf("low-sensitivity leak (Tier-D/NEG) must be allowed to fold even with a real exfil sink")
	}
	for _, worthy := range []string{LeakSensitivityPointerASLR, LeakSensitivityCredential, LeakSensitivityCrossUserData} {
		w := base
		w.LeakSensitivity = worthy
		if terminalNoProgressHoldEvent(w) {
			t.Fatalf("submission-worthy sensitivity %q must keep the lead spared from the fold", worthy)
		}
	}
	unknown := base
	unknown.LeakSensitivity = "brand-new-kind"
	if terminalNoProgressHoldEvent(unknown) {
		t.Fatalf("unknown sensitivity must fail OPEN (stay spared), never auto-fold a leak")
	}
}

func TestReachableTargetsRewriteAbortingMdimportD2RegardlessOfMethod(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\tartifact_watcher\ttarget_flag_class\tvictim_runner\tlast_distinct_victim_result\thard_wall_status\tcoverage_key\n" +
		"Spotlight importer\tmdworker,mdimport\tImage.mdimporter\tcom.truevision.tga-image\tregistered-parser-facet\tregistered-parser-inventory\ttimeout 120 mdimport -t -d2 <sample> or drop file into indexed directory\tgenerated\tmdworker .ips\t\tattacker file -> mdworker\t\topen\tspotlight-importer-uti:com.apple.mdimporter.image:com.truevision.tga-image\n" +
		"Spotlight Font importer\tmdworker\tFont.mdimporter\tpublic.font\tparser-memory-safety\tdisasm-diff\tmdimport -t -d2 sample.ttf\tcurated\n" +
		"Spotlight importer\tmdworker,mdimport\tAudio.mdimporter\tpublic.audio\tparser-memory-safety\tdisasm-diff\tmdimport -t -d1 sample.wav\tcurated d1 ok\n" +
		"QuickLook thumbnails\tqlmanage\tImage.qlgenerator\tpublic.image\tparser-memory-safety\tdisasm-diff\tqlmanage -t -d2 sample.png\tnot mdimport\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := ReachableTargets()
	if len(targets) != 4 {
		t.Fatalf("targets=%d want 4: %+v", len(targets), targets)
	}
	if got, want := targets[0].Trigger, "timeout 120 mdimport -t -d3 <sample> or drop file into indexed directory"; got != want {
		t.Fatalf("generated registered-parser-inventory trigger=%q want %q", got, want)
	}
	if got, want := targets[1].Trigger, "mdimport -t -d3 sample.ttf"; got != want {
		t.Fatalf("curated -d2 trigger=%q want %q", got, want)
	}
	if got := targets[2].Trigger; got != "mdimport -t -d1 sample.wav" {
		t.Fatalf("working -d1 trigger changed: %q", got)
	}
	if got := targets[3].Trigger; got != "qlmanage -t -d2 sample.png" {
		t.Fatalf("non-mdimport -d2 trigger changed: %q", got)
	}
}

// TestNetworkEgressExfilSinkSparesHold pins the 2026-10-16 vocabulary addition. An OOB read
// whose bytes the kernel itself emits in an outgoing packet (fragment IP options, an ICMP error
// quote) reaches a distinct network observer with no daemon in the path, so daemon-response does
// not describe it. Without a typed value such a lead could only be recorded as "none" and fold.
func TestNetworkEgressExfilSinkSparesHold(t *testing.T) {
	spec, ok := ExfilSinkSpecs[ExfilSinkNetworkEgress]
	if !ok || !spec.DistinctVictim {
		t.Fatalf("%q must be a distinct-victim exfil sink", ExfilSinkNetworkEgress)
	}
	hold := OutcomeEvent{
		Outcome:   "hold",
		Note:      "distinct-victim OOB read; no ips/exfil/write/flag; all deterministic axes covered",
		ExfilSink: ExfilSinkNetworkEgress,
	}
	if terminalNoProgressHoldEvent(hold) {
		t.Fatalf("OOB-read HOLD with ExfilSink=%q must not be auto-folded as terminal-no-progress", hold.ExfilSink)
	}
}

// TestExfilSinkNamesDerivedFromSpecs keeps the CLI vocabulary text derived from ExfilSinkSpecs:
// the observe usage and error strings were hand-copied lists, so adding a sink silently left the
// CLI rejecting-by-omission in its own help text.
func TestExfilSinkNamesDerivedFromSpecs(t *testing.T) {
	names := ExfilSinkNames()
	if len(names) != len(ExfilSinkSpecs) {
		t.Fatalf("ExfilSinkNames=%d ExfilSinkSpecs=%d — vocabulary view drifted", len(names), len(ExfilSinkSpecs))
	}
	for _, n := range names {
		if !ExfilSinks[n] {
			t.Fatalf("%q is advertised but not in ExfilSinks", n)
		}
	}
	if names[len(names)-1] != ExfilSinkNone {
		t.Fatalf("%q must be listed last: it is the assertion made AFTER enumerating the real kinds", ExfilSinkNone)
	}
}

func TestReachableTargetsSkipPlaceholderFixtureRows(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	body := "x\tx\tx\tx\tx\tx\tprobe:eof:lane\tx\tx\tx\tx\tx\tx\tx\n" +
		"Reality handoff\tNovelConsumer\tArbitraryNewParser\tfoo3d\tzero-click-proximity-parser\tgrammar-lifted-shape-probe\topen foo3d with stock consumer\tnote\tconsumer .ips\tcommpage-user\tNovelConsumer distinct victim\tfresh\topen\treality-handoff:arbitrary-new-parser:foo3d\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	targets := ReachableTargets()
	if len(targets) != 1 || targets[0].Parser != "ArbitraryNewParser" {
		t.Fatalf("placeholder row admitted or real row dropped: %+v", targets)
	}
}
