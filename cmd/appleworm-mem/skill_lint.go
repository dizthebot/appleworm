package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	maxSkillDescriptionLen = 1024
	skillCatalogVersion    = 1
	defaultSkillIndexPath  = "data/skill_index.json"
)

var (
	skillNameRE          = regexp.MustCompile(`^[a-z0-9-]+$`)
	frontmatterKeyRE     = regexp.MustCompile(`^[A-Za-z0-9_-]+:\s*`)
	plainScalarKeyLineRE = regexp.MustCompile(`^([A-Za-z0-9_-]+):\s*(.*)$`)
	skillWordRE          = regexp.MustCompile(`[a-z0-9]+`)
	skillSecretPatterns  = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"AWS access key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
		{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"GitHub PAT", regexp.MustCompile(`\bghp_[0-9A-Za-z]{36}\b`)},
	}
	skillSecretAllowRE = regexp.MustCompile(`EXAMPLE|example|placeholder|<[^>]+>|\[[^\]]+\]|\{[0-9,]+\}|\.\.\.`)
)

type skillLintReport struct {
	Issues   []string
	Warnings []string
}

type skillCatalog struct {
	SchemaVersion int                 `json:"schema_version"`
	Source        string              `json:"source"`
	Skills        []skillCatalogEntry `json:"skills"`
}

type skillCatalogEntry struct {
	Name                    string   `json:"name"`
	Path                    string   `json:"path"`
	Description             string   `json:"description"`
	Phase                   []string `json:"phase,omitempty"`
	WinClass                []string `json:"win_class,omitempty"`
	EntryPointTypes         []string `json:"entrypoint_types,omitempty"`
	TrustedFields           []string `json:"trusted_fields,omitempty"`
	Prerequisites           []string `json:"prerequisites,omitempty"`
	ChainsWith              []string `json:"chains_with,omitempty"`
	GateArtifacts           []string `json:"gate_artifacts,omitempty"`
	TargetFlagApplicability []string `json:"target_flag_applicability,omitempty"`
	DefaultOracle           string   `json:"default_oracle,omitempty"`
	ValidatorRoles          []string `json:"validator_roles,omitempty"`
	NegativePolicyTraps     []string `json:"negative_policy_traps,omitempty"`
	SHA256                  string   `json:"sha256"`
}

func skillLintIssues(skillsDir, runnerPath string) []string {
	return skillLint(skillsDir, runnerPath, "").Issues
}

func skillLint(skillsDir, runnerPath, catalogPath string) skillLintReport {
	var report skillLintReport
	denylist := loadSkillIdentifierDenylist()
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		report.Issues = append(report.Issues, fmt.Sprintf("skills: %v", err))
		return report
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		issues, warnings := lintOneSkill(skillsDir, entry.Name(), denylist)
		report.Issues = append(report.Issues, issues...)
		report.Warnings = append(report.Warnings, warnings...)
	}
	report.Issues = append(report.Issues, runnerSkillReferenceIssues(skillsDir, runnerPath)...)
	report.Issues = append(report.Issues, inertSkillOverrideIssues(skillsDir)...)
	if strings.TrimSpace(catalogPath) != "" {
		report.Issues = append(report.Issues, skillCatalogDriftIssues(skillsDir, catalogPath)...)
	}
	return report
}

// inertSkillOverrideIssues flags a "<skillsDir>.local" override tree, which nothing in the
// control plane ever reads, snapshots, or replays. The rulebook once told the runtime host to
// park durable self-authored skill deltas there, so tier=skill meta-evolution wrote into a
// black hole: on 2026-08-13 five overrides sat inert since July, one of them (xpc-entitlement-audit)
// carrying a unique disasm-anchored wall anchor that never reached the canonical tree. The other
// four had meanwhile become stale forks whose replay would have DELETED 321 lines of canonical
// guidance, so "just implement the replay" is not the fix; loudly refusing to let an inert
// divergent override exist is. Canonical skills are the tracked skills/ tree, committed by the
// overseer.
func inertSkillOverrideIssues(skillsDir string) []string {
	skillsDir = strings.TrimRight(filepath.Clean(skillsDir), string(filepath.Separator))
	if skillsDir == "" || skillsDir == "." {
		return nil
	}
	overrideDir := skillsDir + ".local"
	entries, err := os.ReadDir(overrideDir)
	if err != nil {
		// No override tree is the healthy state.
		return nil
	}
	var issues []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		overridePath := filepath.Join(overrideDir, name, "SKILL.md")
		override, err := os.ReadFile(overridePath)
		if err != nil {
			continue
		}
		canonicalPath := filepath.Join(skillsDir, name, "SKILL.md")
		canonical, err := os.ReadFile(canonicalPath)
		if err != nil {
			issues = append(issues, fmt.Sprintf("inert skill override %s has no canonical %s; nothing reads the override tree, so fold it into %s or archive it", overridePath, canonicalPath, skillsDir))
			continue
		}
		if !bytes.Equal(bytes.TrimSpace(override), bytes.TrimSpace(canonical)) {
			issues = append(issues, fmt.Sprintf("inert skill override %s diverges from canonical %s; nothing reads the override tree, so fold the additive content into %s and archive the override", overridePath, canonicalPath, skillsDir))
		}
	}
	sort.Strings(issues)
	return issues
}

func lintOneSkill(skillsDir, name string, denylist map[string]bool) ([]string, []string) {
	var issues, warnings []string
	path := filepath.Join(skillsDir, name, "SKILL.md")
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("skill %q: missing SKILL.md", name)}, nil
	}
	raw := string(rawBytes)
	meta, ok := skillFrontmatter(raw)
	if !ok {
		return []string{fmt.Sprintf("skill %q: missing frontmatter", name)}, nil
	}
	issues = append(issues, yamlFrontmatterIssues(name, meta)...)
	declared := frontmatterValue(meta, "name")
	if declared == "" {
		issues = append(issues, fmt.Sprintf("skill %q: missing name", name))
	} else {
		if !skillNameRE.MatchString(declared) {
			issues = append(issues, fmt.Sprintf("skill %q: frontmatter name %q must match ^[a-z0-9-]+$", name, declared))
		}
		if declared != name {
			issues = append(issues, fmt.Sprintf("skill %q: frontmatter name %q mismatch", name, declared))
		}
	}
	desc := frontmatterValue(meta, "description")
	if desc == "" {
		issues = append(issues, fmt.Sprintf("skill %q: missing description", name))
	} else if len(desc) > maxSkillDescriptionLen {
		warnings = append(warnings, fmt.Sprintf("skill %q: description %d chars > %d guideline", name, len(desc), maxSkillDescriptionLen))
	}
	issues = append(issues, skillSecretIssues(name, raw)...)
	if len(denylist) > 0 {
		issues = append(issues, skillIdentifierIssues(name, raw, denylist)...)
	}
	return issues, warnings
}

func yamlFrontmatterIssues(name, meta string) []string {
	var issues []string
	for idx, line := range strings.Split(meta, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := plainScalarKeyLineRE.FindStringSubmatch(trimmed)
		if len(m) != 3 {
			continue
		}
		val := strings.TrimSpace(m[2])
		if val == "" || val == ">" || val == "|" || strings.HasPrefix(val, ">-") || strings.HasPrefix(val, "|-") {
			continue
		}
		if strings.HasPrefix(val, "\"") || strings.HasPrefix(val, "'") {
			continue
		}
		if strings.Contains(val, ": ") {
			issues = append(issues, fmt.Sprintf("skill %q:%d: frontmatter %q is an unquoted scalar containing ': '; use quotes or a folded block", name, idx+2, m[1]))
		}
	}
	return issues
}

func skillSecretIssues(name, raw string) []string {
	var issues []string
	for lineno, line := range strings.Split(raw, "\n") {
		for _, pat := range skillSecretPatterns {
			for _, match := range pat.re.FindAllString(line, -1) {
				window := line
				if skillSecretAllowRE.MatchString(match) || skillSecretAllowRE.MatchString(window) {
					continue
				}
				issues = append(issues, fmt.Sprintf("skill %q:%d: possible %s leaked", name, lineno+1, pat.label))
			}
		}
	}
	return issues
}

func skillIdentifierIssues(name, raw string, denylist map[string]bool) []string {
	var issues []string
	for _, shingle := range skillIdentifierShingles(raw) {
		sum := sha256.Sum256([]byte(shingle))
		if denylist[hex.EncodeToString(sum[:])] {
			issues = append(issues, fmt.Sprintf("skill %q: client/engagement identifier denylist match", name))
			break
		}
	}
	return issues
}

func skillIdentifierShingles(raw string) []string {
	words := skillWordRE.FindAllString(strings.ToLower(raw), -1)
	var out []string
	for i, word := range words {
		out = append(out, word)
		if i+1 < len(words) {
			out = append(out, word+" "+words[i+1])
		}
	}
	return out
}

func loadSkillIdentifierDenylist() map[string]bool {
	out := map[string]bool{}
	loadHashes := func(path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.ToLower(strings.TrimSpace(line))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out[line] = true
		}
	}
	loadHashes(filepath.Join("scripts", ".identifier-denylist.sha256"))
	raw, err := os.ReadFile(filepath.Join("scripts", ".identifier-denylist.local"))
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.ToLower(strings.TrimSpace(line))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			sum := sha256.Sum256([]byte(strings.Join(strings.Fields(line), " ")))
			out[hex.EncodeToString(sum[:])] = true
		}
	}
	return out
}

func runnerSkillReferenceIssues(skillsDir, runnerPath string) []string {
	if strings.TrimSpace(runnerPath) == "" {
		return nil
	}
	raw, err := os.ReadFile(runnerPath)
	if err != nil {
		return []string{fmt.Sprintf("runner skills check: %v", err)}
	}
	re := regexp.MustCompile(`skills/([A-Za-z0-9_.-]+)/SKILL\.md`)
	var issues []string
	seen := map[string]bool{}
	for _, match := range re.FindAllStringSubmatch(string(raw), -1) {
		if len(match) < 2 || seen[match[1]] {
			continue
		}
		seen[match[1]] = true
		if _, err := os.Stat(filepath.Join(skillsDir, match[1], "SKILL.md")); err != nil {
			issues = append(issues, fmt.Sprintf("runner references missing skill %q", match[1]))
		}
	}
	return issues
}

func buildSkillCatalog(skillsDir string) (skillCatalog, error) {
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		return skillCatalog{}, err
	}
	catalog := skillCatalog{
		SchemaVersion: skillCatalogVersion,
		Source:        filepath.ToSlash(filepath.Join(skillsDir, "*", "SKILL.md")),
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		path := filepath.Join(skillsDir, name, "SKILL.md")
		raw, err := os.ReadFile(path)
		if err != nil {
			return skillCatalog{}, err
		}
		meta, ok := skillFrontmatter(string(raw))
		if !ok {
			return skillCatalog{}, fmt.Errorf("skill %q missing frontmatter", name)
		}
		sum := sha256.Sum256(raw)
		catalog.Skills = append(catalog.Skills, skillCatalogEntry{
			Name:                    name,
			Path:                    filepath.ToSlash(path),
			Description:             frontmatterValue(meta, "description"),
			Phase:                   frontmatterList(meta, "phase"),
			WinClass:                frontmatterList(meta, "win_class"),
			EntryPointTypes:         frontmatterList(meta, "entrypoint_types"),
			TrustedFields:           frontmatterList(meta, "trusted_fields"),
			Prerequisites:           frontmatterList(meta, "prerequisites"),
			ChainsWith:              frontmatterList(meta, "chains_with"),
			GateArtifacts:           frontmatterList(meta, "gate_artifacts"),
			TargetFlagApplicability: frontmatterList(meta, "target_flag_applicability"),
			DefaultOracle:           frontmatterValue(meta, "default_oracle"),
			ValidatorRoles:          frontmatterList(meta, "validator_roles"),
			NegativePolicyTraps:     frontmatterList(meta, "negative_policy_traps"),
			SHA256:                  hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(catalog.Skills, func(i, j int) bool {
		return catalog.Skills[i].Name < catalog.Skills[j].Name
	})
	return catalog, nil
}

func skillCatalogBytes(catalog skillCatalog) []byte {
	raw, _ := json.MarshalIndent(catalog, "", "  ")
	return append(raw, '\n')
}

func skillCatalogDriftIssues(skillsDir, catalogPath string) []string {
	catalog, err := buildSkillCatalog(skillsDir)
	if err != nil {
		return []string{fmt.Sprintf("skill index build: %v", err)}
	}
	want := skillCatalogBytes(catalog)
	got, err := os.ReadFile(catalogPath)
	if err != nil {
		return []string{fmt.Sprintf("skill index missing/stale: %v; run './bin/appleworm-mem skill-index -write'", err)}
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		return []string{fmt.Sprintf("skill index drift: %s does not match %s; run './bin/appleworm-mem skill-index -write'", catalogPath, catalog.Source)}
	}
	return nil
}

func cmdSkillIndex(args []string) {
	fs := flagSet("skill-index")
	skillsDir := fs.String("skills-dir", "skills", "skills directory")
	outPath := fs.String("path", defaultSkillIndexPath, "skill index path")
	write := fs.Bool("write", false, "write the deterministic skill index")
	asJSON := fs.Bool("json", false, "print the generated index JSON")
	_ = fs.Parse(args)
	catalog, err := buildSkillCatalog(*skillsDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skill-index:", err)
		os.Exit(1)
	}
	raw := skillCatalogBytes(catalog)
	if *asJSON {
		fmt.Print(string(raw))
		return
	}
	if *write {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "skill-index:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "skill-index:", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s (%d skills)\n", *outPath, len(catalog.Skills))
		return
	}
	if issues := skillCatalogDriftIssues(*skillsDir, *outPath); len(issues) > 0 {
		for _, issue := range issues {
			fmt.Fprintln(os.Stderr, issue)
		}
		os.Exit(1)
	}
	fmt.Printf("skill index clean: %s (%d skills)\n", *outPath, len(catalog.Skills))
}

func flagSet(name string) *flag.FlagSet {
	return flag.NewFlagSet(name, flag.ExitOnError)
}

func skillFrontmatter(body string) (string, bool) {
	body = strings.TrimPrefix(body, "\ufeff")
	if !strings.HasPrefix(body, "---\n") {
		return "", false
	}
	rest := strings.TrimPrefix(body, "---\n")
	idx := strings.Index(rest, "\n---")
	if idx < 0 {
		return "", false
	}
	return rest[:idx], true
}

func frontmatterValue(meta, key string) string {
	prefix := key + ":"
	lines := strings.Split(meta, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		if val == ">" || val == "| " || val == "|" || strings.HasPrefix(val, ">-") || strings.HasPrefix(val, "|-") {
			return strings.Trim(collectFrontmatterBlock(lines[i+1:], val), " \"'")
		}
		if val == "" {
			return strings.Trim(collectFrontmatterBlock(lines[i+1:], ">"), " \"'")
		}
		return strings.Trim(val, " \"'")
	}
	return ""
}

func frontmatterList(meta, key string) []string {
	prefix := key + ":"
	lines := strings.Split(meta, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
		if val == "" {
			return splitFrontmatterList(collectFrontmatterListBlock(lines[i+1:]))
		}
		if val == ">" || val == "| " || val == "|" || strings.HasPrefix(val, ">-") || strings.HasPrefix(val, "|-") {
			return splitFrontmatterList(collectFrontmatterBlock(lines[i+1:], val))
		}
		return splitFrontmatterList(val)
	}
	return nil
}

func splitFrontmatterList(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "- ")
		for _, part := range strings.Split(line, ",") {
			item := strings.Trim(strings.TrimSpace(part), " \"'")
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func collectFrontmatterListBlock(lines []string) string {
	var parts []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if startsAtColumnZero(line) && frontmatterKeyRE.MatchString(trimmed) {
			break
		}
		parts = append(parts, trimmed)
	}
	return strings.Join(parts, "\n")
}

func collectFrontmatterBlock(lines []string, style string) string {
	var parts []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if startsAtColumnZero(line) && frontmatterKeyRE.MatchString(trimmed) {
			break
		}
		parts = append(parts, trimmed)
	}
	if strings.HasPrefix(style, "|") {
		return strings.Join(parts, "\n")
	}
	return strings.Join(parts, " ")
}

func startsAtColumnZero(line string) bool {
	if line == "" {
		return true
	}
	r, _ := utf8FirstRune(line)
	return !unicode.IsSpace(r)
}

func utf8FirstRune(s string) (rune, int) {
	for i, r := range s {
		return r, i
	}
	return 0, 0
}
