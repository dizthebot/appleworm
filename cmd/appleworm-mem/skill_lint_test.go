package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSkillForLintTest(t *testing.T, skills, name, body string) {
	t.Helper()
	dir := filepath.Join(skills, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSkillLintIssues(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	writeSkillForLintTest(t, skills, "good-skill", `---
name: good-skill
description: Good test skill.
---

# Good
`)
	runner := filepath.Join(root, "runner.mjs")
	if err := os.WriteFile(runner, []byte("read skills/good-skill/SKILL.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := skillLintIssues(skills, runner); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}

	if err := os.WriteFile(runner, []byte("read skills/missing-skill/SKILL.md\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := strings.Join(skillLintIssues(skills, runner), "\n")
	if !strings.Contains(issues, "missing-skill") {
		t.Fatalf("issues=%q, want missing runner skill", issues)
	}
}

func TestSkillLintStrictFrontmatterAndSecretScan(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	writeSkillForLintTest(t, skills, "bad-yaml", `---
name: bad-yaml
description: Invalid trigger: plain scalar colon-space breaks strict YAML parsers.
---

# Bad
`)
	writeSkillForLintTest(t, skills, "secret-skill", `---
name: secret-skill
description: Valid description.
---

token := "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
`)
	issues := strings.Join(skillLintIssues(skills, ""), "\n")
	if !strings.Contains(issues, "unquoted scalar containing ': '") {
		t.Fatalf("issues=%q, want YAML scalar trap", issues)
	}
	if !strings.Contains(issues, "possible GitHub PAT leaked") {
		t.Fatalf("issues=%q, want secret leak", issues)
	}
}

func TestSkillLintFoldedDescriptionAndLengthWarning(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	long := strings.Repeat("x", maxSkillDescriptionLen+1)
	writeSkillForLintTest(t, skills, "folded-skill", `---
name: folded-skill
description: >
  Use when a trigger has a colon: folded frontmatter remains strict-YAML safe.
---

# Folded
`)
	writeSkillForLintTest(t, skills, "long-skill", `---
name: long-skill
description: `+long+`
---

# Long
`)
	report := skillLint(skills, "", "")
	if len(report.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", report.Issues)
	}
	if len(report.Warnings) != 1 || !strings.Contains(report.Warnings[0], "description") {
		t.Fatalf("warnings=%+v, want one description-length warning", report.Warnings)
	}
}

func TestSkillCatalogDriftIssues(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	writeSkillForLintTest(t, skills, "good-skill", `---
name: good-skill
description: Good test skill.
---

# Good
`)
	catalog, err := buildSkillCatalog(skills)
	if err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, "skill_index.json")
	if err := os.WriteFile(indexPath, skillCatalogBytes(catalog), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := skillCatalogDriftIssues(skills, indexPath); len(issues) != 0 {
		t.Fatalf("unexpected catalog issues: %+v", issues)
	}
	writeSkillForLintTest(t, skills, "good-skill", `---
name: good-skill
description: Changed test skill.
---

# Good
`)
	issues := strings.Join(skillCatalogDriftIssues(skills, indexPath), "\n")
	if !strings.Contains(issues, "skill index drift") {
		t.Fatalf("issues=%q, want catalog drift", issues)
	}
}

func TestSkillCatalogIncludesReviewMetadata(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	writeSkillForLintTest(t, skills, "review-skill", `---
name: review-skill
description: Good review-lane skill.
phase:
  - threat-model
  - entrypoint-discovery
win_class: oob-read, sandbox-escape
entrypoint_types: xpc, quicklook
trusted_fields: count, length
prerequisites: threat_model_packet, entrypoint_packet
chains_with: apple-verify-gates, apple-red-team
gate_artifacts: victim_ips, denied_baseline
target_flag_applicability: commpage-user, not_applicable
default_oracle: verify-gate
validator_roles: reachability-checker, gate0-checker
negative_policy_traps: self-harness, static-only
---

# Good
`)
	catalog, err := buildSkillCatalog(skills)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Skills) != 1 {
		t.Fatalf("catalog=%+v, want one skill", catalog.Skills)
	}
	got := catalog.Skills[0]
	if strings.Join(got.Phase, ",") != "threat-model,entrypoint-discovery" {
		t.Fatalf("phase=%+v", got.Phase)
	}
	if strings.Join(got.WinClass, ",") != "oob-read,sandbox-escape" {
		t.Fatalf("win_class=%+v", got.WinClass)
	}
	if got.DefaultOracle != "verify-gate" {
		t.Fatalf("default_oracle=%q", got.DefaultOracle)
	}
	raw := string(skillCatalogBytes(catalog))
	for _, want := range []string{`"phase"`, `"entrypoint_types"`, `"gate_artifacts"`, `"validator_roles"`, `"negative_policy_traps"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("catalog JSON missing %s: %s", want, raw)
		}
	}
}

// TestInertSkillOverrideIssues pins the black-hole guard: a "<skills>.local" override tree is
// read by nothing in the control plane, so a divergent override silently loses self-authored
// skill content. Absent tree and byte-identical leftovers must stay silent (no false CRIT);
// divergent and orphan overrides must fail loudly.
func TestInertSkillOverrideIssues(t *testing.T) {
	root := t.TempDir()
	skills := filepath.Join(root, "skills")
	writeSkillForLintTest(t, skills, "good-skill", `---
name: good-skill
description: Good test skill.
---

# Good
`)

	// No override tree at all is the healthy state.
	if issues := inertSkillOverrideIssues(skills); len(issues) != 0 {
		t.Fatalf("absent override tree must be silent, got %+v", issues)
	}

	// A byte-identical leftover override loses nothing, so it must not raise a CRIT.
	overrides := skills + ".local"
	writeSkillForLintTest(t, overrides, "good-skill", `---
name: good-skill
description: Good test skill.
---

# Good
`)
	if issues := inertSkillOverrideIssues(skills); len(issues) != 0 {
		t.Fatalf("identical override must be silent, got %+v", issues)
	}

	// A divergent override is unmerged content the loop believes is live. Fail loudly.
	writeSkillForLintTest(t, overrides, "good-skill", `---
name: good-skill
description: Good test skill.
---

# Good

## Hard-won wall anchor that never reached canonical
`)
	issues := strings.Join(inertSkillOverrideIssues(skills), "\n")
	if !strings.Contains(issues, "inert skill override") || !strings.Contains(issues, "diverges") {
		t.Fatalf("issues=%q, want divergent inert override", issues)
	}

	// An override with no canonical counterpart is a wholly lost skill.
	writeSkillForLintTest(t, overrides, "orphan-skill", `---
name: orphan-skill
description: Orphan test skill.
---

# Orphan
`)
	issues = strings.Join(inertSkillOverrideIssues(skills), "\n")
	if !strings.Contains(issues, "has no canonical") {
		t.Fatalf("issues=%q, want orphan inert override", issues)
	}

	// The guard must be wired into the doctor-facing report, not just callable.
	report := skillLint(skills, "", "")
	if !strings.Contains(strings.Join(report.Issues, "\n"), "inert skill override") {
		t.Fatalf("skillLint report=%+v, want inert override issue surfaced to doctor", report.Issues)
	}
}
