package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// patch_sufficiency.go implements the structural gate for the operator rule
// "a CVE number is not a patch check": before a CVE/submitted lead is retired as
// patched/duplicate, a CURRENT-BUILD patch-present + incomplete-fix sweep must be
// recorded as a typed row. The gate keys off these typed fields only — never off
// prose in a close note. See feedback_check_patch_sufficiency_on_cve_leads.
//
// Why this is a gate and not a reminder (2026-10-09): browser-webcontent was
// retired as "patched" on the strength of a prior-pass row from an OLDER build
// (26A428) with no incomplete-fix sweep. The fix turned out sufficient on
// re-check, but the close happened before the check — exactly the sequence that
// loses incomplete-fix variants (cf. AppleRAID CVE-2026-43681 incomplete fix).

const patchSufficiencyFileName = "patch_sufficiency.jsonl"

// cvePatchGateKeyRe matches a CVE id embedded in a lead key; such a lead is
// auto-gated regardless of the caller's disposition flag.
var cvePatchGateKeyRe = regexp.MustCompile(`(?i)cve-\d{4}-\d{3,}`)

// PatchSufficiencyRecord is a typed assertion that a CVE/submitted lead's fix was
// re-verified on a named build. `sufficient` is admissible ONLY when both the
// patch-present and incomplete-fix-swept checks passed; the enum cannot be forged
// past those booleans (RecordPatchSufficiency enforces it).
type PatchSufficiencyRecord struct {
	Unix               int64  `json:"unix"`
	Lead               string `json:"lead"`
	CVE                string `json:"cve,omitempty"`
	Ticket             string `json:"ticket,omitempty"`
	TargetBuild        string `json:"target_build"`
	Location           string `json:"location,omitempty"`
	PatchPresent       bool   `json:"patch_present"`
	IncompleteFixSwept bool   `json:"incomplete_fix_swept"`
	Verdict            string `json:"verdict"` // sufficient | incomplete | unchecked
	Evidence           string `json:"evidence,omitempty"`
	SourceRev          string `json:"source_rev,omitempty"`
}

func patchSufficiencyPath() string { return dataPath(patchSufficiencyFileName) }

// RecordPatchSufficiency appends a typed patch-sufficiency row. A build anchor is
// required — a prior-build check never verifies the current target
// (appleworm-pass-provenance) — and `sufficient` requires both boolean checks true.
func RecordPatchSufficiency(rec PatchSufficiencyRecord) (PatchSufficiencyRecord, error) {
	rec.Lead = strings.TrimSpace(rec.Lead)
	rec.TargetBuild = strings.TrimSpace(rec.TargetBuild)
	rec.Verdict = strings.ToLower(strings.TrimSpace(rec.Verdict))
	if rec.Lead == "" {
		return PatchSufficiencyRecord{}, fmt.Errorf("patch-sufficiency: -lead required")
	}
	if rec.TargetBuild == "" {
		return PatchSufficiencyRecord{}, fmt.Errorf("patch-sufficiency: -build required (a prior-build check does not verify the current target)")
	}
	switch rec.Verdict {
	case "sufficient", "incomplete", "unchecked":
	default:
		return PatchSufficiencyRecord{}, fmt.Errorf("patch-sufficiency: -verdict must be sufficient|incomplete|unchecked")
	}
	if rec.Verdict == "sufficient" && !(rec.PatchPresent && rec.IncompleteFixSwept) {
		return PatchSufficiencyRecord{}, fmt.Errorf("patch-sufficiency: verdict=sufficient requires BOTH -patch-present and -incomplete-fix-swept (a CVE number is not a patch check)")
	}
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return PatchSufficiencyRecord{}, err
	}
	line = append(line, '\n')
	if err := appendLineLocked(patchSufficiencyPath(), line); err != nil {
		return PatchSufficiencyRecord{}, err
	}
	return rec, nil
}

// ReadPatchSufficiency returns all recorded rows (oldest first).
func ReadPatchSufficiency() []PatchSufficiencyRecord {
	f, err := os.Open(patchSufficiencyPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []PatchSufficiencyRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r PatchSufficiencyRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// PatchSufficiencyVerified reports whether `lead` has a SUFFICIENT patch-check row
// anchored to exactly `build`. Build equality is exact on purpose: a sufficient
// row on an older build does not clear the gate on the current target.
func PatchSufficiencyVerified(lead, build string) (bool, PatchSufficiencyRecord) {
	lead = strings.TrimSpace(lead)
	build = strings.TrimSpace(build)
	var best PatchSufficiencyRecord
	found := false
	for _, r := range ReadPatchSufficiency() {
		if !strings.EqualFold(strings.TrimSpace(r.Lead), lead) {
			continue
		}
		if build != "" && !strings.EqualFold(strings.TrimSpace(r.TargetBuild), build) {
			continue
		}
		if r.Verdict == "sufficient" && r.PatchPresent && r.IncompleteFixSwept {
			if !found || r.Unix >= best.Unix {
				best = r
				found = true
			}
		}
	}
	return found, best
}

// PatchSufficiencyGateApplies reports, from TYPED signals only, whether the gate
// must be satisfied before `key` is retired as patched/duplicate: the caller
// declared the disposition (asPatchedDup) OR the lead key carries a CVE id. The
// submitted-surface-mapped case (a lead whose key has no CVE id but matches a
// sent ticket) is enforced by the escalation reconciler, which already resolves
// that mapping; this predicate never parses prose.
func PatchSufficiencyGateApplies(key string, asPatchedDup bool) bool {
	return asPatchedDup || cvePatchGateKeyRe.MatchString(key)
}

// SubmitEscalationGated routes escalate-submit through the patch-sufficiency gate.
// When the gate applies and no sufficient current-build row exists, the lead is
// NOT retired; the caller receives a typed refusal reason instead of a silent
// close. When the gate does not apply (new-finding submission), it is a thin
// pass-through to SubmittedEscalation.
func SubmitEscalationGated(key, ticket, note, build string, asPatchedDup bool) (bool, string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return false, "lead required"
	}
	if PatchSufficiencyGateApplies(key, asPatchedDup) {
		if ok, _ := PatchSufficiencyVerified(key, build); !ok {
			return false, fmt.Sprintf("patch-sufficiency-unverified: %q is CVE/patched-dup disposition; record a sufficient patch-sufficiency row on build %q (patch present + incomplete-fix swept) before retiring it — a CVE number is not a patch check", key, build)
		}
	}
	if SubmittedEscalation(key, ticket, note) {
		return true, "submitted"
	}
	return false, "unchanged"
}

// CurrentHostBuild returns the live macOS build, used to anchor the gate when the
// caller did not pass -build explicitly.
func CurrentHostBuild() string {
	out, err := exec.Command("/usr/bin/sw_vers", "-buildVersion").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
