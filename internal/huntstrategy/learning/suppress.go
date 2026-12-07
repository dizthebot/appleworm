package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func tokenizeSurfaceStrategy(s string) []string {
	s = strings.ToLower(s)
	var toks []string
	var cur strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			cur.WriteRune(r)
		default:
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
		}
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

func tokenSequenceContains(hay []string, needle []string) bool {
	if len(needle) == 0 || len(hay) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

type StandingProtectionLedger struct {
	Version int                       `json:"version"`
	Kind    string                    `json:"kind"`
	Entries []StandingProtectionEntry `json:"entries"`
}

type StandingProtectionEntry struct {
	Token             string `json:"token"`
	Reason            string `json:"reason,omitempty"`
	Ticket            string `json:"ticket,omitempty"`
	Status            string `json:"status,omitempty"`
	Package           string `json:"package,omitempty"`
	PackageID         string `json:"package_id,omitempty"`
	Surface           string `json:"surface,omitempty"`
	Component         string `json:"component,omitempty"`
	Strategy          string `json:"strategy,omitempty"`
	ComponentClass    string `json:"component_class,omitempty"`
	Boundary          string `json:"boundary,omitempty"`
	Primitive         string `json:"primitive,omitempty"`
	RootCauseLocation string `json:"root_cause_location,omitempty"`
	// AdvisoryImage is the CVE-advisory's OWN target image (e.g. the framework
	// binary the patch actually touched). It is NOT the sibling daemon image
	// that may be the observable surface. When populated, a wall/dead/covered
	// verdict on the sibling component requires >=1 coverage cell on this
	// advisory image plus a complete wall record (b)/(d).
	AdvisoryImage        string `json:"advisory_image,omitempty"`
	AppliesToPackageLint *bool  `json:"applies_to_package_lint,omitempty"`
}

type PackageIdentity struct {
	Package   string
	Surface   string
	Component string
	Strategy  string
}

// suppress.go is the LEAK analogue of the crash known-submitted-duplicate gate.
// A crash matching an already-submitted finding's faulting
// function is triaged as a duplicate and not re-banked; a captured side-effect (leak) had no such
// gate, so the confirm path re-minted reward-5 "CONFIRMED" findings — with fresh Slack alerts and
// draft scaffolds — for leads already sent to Apple or triaged dead. data/learning/suppress.json
// is the curated denylist. Plaintext ledgers are intentionally unsupported; a missing JSON ledger
// must fail health instead of silently disabling standing protection.
//
// Read fresh each call (the file is a few KB; Observe runs at most once per cycle, minutes apart) so
// an edit takes effect without a daemon restart.
func suppressTokens() []string {
	return standingProtectionTokens(dataPath("suppress.json"))
}

func SuppressTokenCount() int {
	return len(suppressTokens())
}

func SubmittedSurfaceTokenCount() int {
	return len(submittedSurfaceTokens())
}

func SubmittedSurfaceFile() string {
	return filepath.Join(filepath.Dir(root()), "submitted_surfaces.json")
}

// IsSuppressedLead reports whether a finding's surface/strategy/note matches an already-submitted or
// dead lead in data/learning/suppress.json. The caller restricts this to leak-class outcomes so a
// genuinely novel CRASH on the same surface (e.g. a real CoreWLAN memory-corruption vs the known
// CoreWLAN location-leak) is never suppressed.
func exactTokenMatch(hay []string, needle []string) bool {
	if len(hay) != len(needle) {
		return false
	}
	for i := range hay {
		if hay[i] != needle[i] {
			return false
		}
	}
	return true
}

// IsSuppressedLead reports whether a leak-class attempt matches a curated suppress.json row.
//
// The decision logic lives in SuppressedLeadMatch (standing_protection_attribution.go) and this is
// a thin wrapper over it. Keeping ONE implementation is deliberate: the gate previously answered a
// bare bool, so when it blocked a real Gate-0 artifact nothing could say which curated row did it.
// A separate "explain" helper would have been free to drift from the decision it explains; a
// wrapper cannot.
//
// The matcher unions three haystacks, and that behavior is preserved verbatim in
// SuppressedLeadMatch:
//   - the raw lowercased surface+strategy+note text (substring);
//   - the same text with run-identity segments stripped by canonicalRunKey, so a precise operator
//     token keeps biting when the loop re-mints a strategy with a fresh cycle counter
//     ("casefold-replay-cycle35" -> "casefold-replay");
//   - the STRUCTURED token sequence, matched with the same tokenSequenceContains matcher the
//     crash/flag gate uses, so a separator seam between ledger spelling
//     ("nehelper-cachemanager-command8-controlled-boundary") and the live arm
//     ("nehelper CacheManager" + " " + "command8-controlled-boundary") cannot silently kill a
//     curated token. Single-token needles are skipped in that third pass because a one-word needle
//     already has substring semantics above.
func IsSuppressedLead(r AttemptResult) bool {
	_, ok := SuppressedLeadMatch(r)
	return ok
}

// submittedSurfaceTokens reads JSON standing-protection ledgers — CRASH/flag analogue of
// suppress.json. Lives one directory above learning store (data/). Read fresh each call so edits
// take effect without daemon restart.
// submittedSurfaceLedgerPaths is the single source of truth for which curated files carry
// crash/flag standing protection. Attribution (standing_protection_attribution.go) reads the same
// list, so the gate and the explanation of the gate can never diverge on which files they consult.
func submittedSurfaceLedgerPaths() []string {
	var paths []string
	for _, name := range []string{"submitted_surfaces.json", "submitted_surfaces_portal_2026_07_10.json"} {
		paths = append(paths, filepath.Join(filepath.Dir(root()), name))
	}
	return paths
}

func submittedSurfaceTokens() []string {
	var toks []string
	for _, path := range submittedSurfaceLedgerPaths() {
		toks = append(toks, standingProtectionTokens(path)...)
	}
	return toks
}

func submittedSurfaceEntries() []StandingProtectionEntry {
	var out []StandingProtectionEntry
	for _, path := range submittedSurfaceLedgerPaths() {
		out = append(out, standingProtectionEntries(path)...)
	}
	return out
}

func AllStandingProtectionTokens() []string {
	out := submittedSurfaceTokens()
	out = append(out, suppressTokens()...)
	return out
}

func PackageIdentityMatchesStandingProtection(id PackageIdentity) bool {
	for _, entry := range AllStandingProtectionEntries() {
		if packageIdentityMatchesStandingProtectionEntry(id, entry) {
			return true
		}
	}
	return false
}

func AllStandingProtectionEntries() []StandingProtectionEntry {
	var out []StandingProtectionEntry
	for _, path := range []string{
		filepath.Join(filepath.Dir(root()), "submitted_surfaces.json"),
		filepath.Join(filepath.Dir(root()), "submitted_surfaces_portal_2026_07_10.json"),
		dataPath("suppress.json"),
	} {
		out = append(out, standingProtectionEntries(path)...)
	}
	return out
}

func standingProtectionEntries(path string) []StandingProtectionEntry {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ledger StandingProtectionLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil
	}
	return ledger.Entries
}

func packageIdentityMatchesStandingProtectionEntry(id PackageIdentity, entry StandingProtectionEntry) bool {
	if entry.AppliesToPackageLint != nil && !*entry.AppliesToPackageLint {
		return false
	}
	checks := []struct {
		want string
		got  string
	}{
		{entry.Package, id.Package},
		{entry.PackageID, id.Package},
		{entry.Surface, id.Surface},
		{entry.Component, id.Component},
		{entry.Strategy, id.Strategy},
	}
	used := false
	for _, check := range checks {
		want := normalizeStandingProtectionIdentity(check.want)
		if want == "" {
			continue
		}
		used = true
		if want != normalizeStandingProtectionIdentity(check.got) {
			return false
		}
	}
	return used
}

func normalizeStandingProtectionIdentity(s string) string {
	fields := tokenizeSurfaceStrategy(s)
	return strings.Join(fields, "-")
}

func normalizeStructuredStandingProtectionIdentity(s string) string {
	s = strings.ReplaceAll(s, "->", " to ")
	return normalizeStandingProtectionIdentity(s)
}

func standingProtectionTokens(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var ledger StandingProtectionLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil
	}
	var toks []string
	for _, entry := range ledger.Entries {
		t := strings.ToLower(strings.TrimSpace(entry.Token))
		if t != "" {
			toks = append(toks, t)
		}
	}
	return toks
}

// IsSubmittedSurface reports whether a crash/flag/leak attempt matches an already-submitted
// curated row. The decision logic lives in SubmittedSurfaceMatch
// (standing_protection_attribution.go); this is a thin wrapper so the gate and its attribution are
// one implementation and cannot drift.
//
// Match order and predicates are preserved there verbatim: structured component/boundary/primitive
// identity first, then curated token needles (single-token needles must match the whole surface or
// whole strategy exactly; multi-token needles match as a token SEQUENCE, against both the raw and
// the canonicalRunKey-stripped haystacks), then the note self-admission markers that catch the
// NEXT fresh-alias re-fire before it banks reward.
func IsSubmittedSurface(r AttemptResult) bool {
	_, ok := SubmittedSurfaceMatch(r)
	return ok
}

// IsSubmittedComponent reports whether an exact executable/service identity is already named by
// a submitted-surface ledger entry. This is intentionally narrower than IsSubmittedSurface: it is
// for discovery queues that know only the concrete component, before a new strategy or primitive
// exists. Matching whole normalized tokens avoids substring collisions between sibling services.
func IsSubmittedComponent(component string) bool {
	want := tokenizeSurfaceStrategy(filepath.Base(strings.TrimSpace(component)))
	if len(want) == 0 {
		return false
	}
	wants := [][]string{want}
	if len(want) > 2 && want[0] == "com" && want[1] == "apple" {
		wants = append(wants, want[2:])
	}
	for _, entry := range submittedSurfaceEntries() {
		for _, identity := range []string{entry.Token, entry.Component, entry.Surface} {
			hay := tokenizeSurfaceStrategy(identity)
			for _, candidate := range wants {
				if tokenSequenceContains(hay, candidate) {
					return true
				}
			}
		}
	}
	return false
}

func submittedSurfaceStructuredMatch(r AttemptResult, entry StandingProtectionEntry) bool {
	if packageID := normalizeStructuredStandingProtectionIdentity(entry.PackageID); packageID != "" {
		if normalizeStructuredStandingProtectionIdentity(r.Lead) == packageID {
			return true
		}
	}
	if pkg := normalizeStructuredStandingProtectionIdentity(entry.Package); pkg != "" {
		if normalizeStructuredStandingProtectionIdentity(r.Lead) == pkg {
			return true
		}
	}
	checks := []struct {
		want string
		got  string
	}{
		{entry.ComponentClass, r.ComponentClass},
		{entry.Boundary, r.Boundary},
		{entry.Primitive, r.Primitive},
	}
	for _, check := range checks {
		want := normalizeStructuredStandingProtectionIdentity(check.want)
		got := normalizeStructuredStandingProtectionIdentity(check.got)
		if want == "" || got == "" || want != got {
			return false
		}
	}
	// Root-cause location is an optional fourth identity dimension. Older curated entries
	// intentionally retain their three-field behavior, while entries that name an exact
	// selector/check/parser must not suppress a different implementation flaw under the same
	// component, boundary, and broad primitive class.
	if want := normalizeStructuredStandingProtectionIdentity(entry.RootCauseLocation); want != "" {
		if got := normalizeStructuredStandingProtectionIdentity(r.RootCauseLocation); got == "" || want != got {
			return false
		}
	}
	return true
}

// duplicateSelfAdmissionMarkers are curated multi-word phrases the hunter writes in an attempt
// note when it KNOWS it is re-demonstrating a bug already submitted, rejected, or fully packaged
// (grounded in the actual re-fire rows in data/learning/outcomes.jsonl: the installd/PKCoreShove
// GUI-distinct-invoker and USD composition-arc families). Each phrase is specific enough that a
// genuinely new finding would not contain it; a bare word like "sibling" or "ticket" is
// deliberately excluded to avoid over-suppressing novel work that merely references prior context.
var duplicateSelfAdmissionMarkers = []string{
	"root-cause as prior rejected",  // "same installd root-cause as prior REJECTED ... submission"
	"root-cause as prior submitted", // submitted-ticket variant of the same admission
	"unchanged from submitted ticket",
	"unchanged from the submitted ticket",
	"corroborating sibling primitive, not a new ticket",
	"not a new ticket",                    // explicit self-demotion to a corroboration, not a finding
	"already demonstrated on the sibling", // "matching the ceiling already demonstrated on the sibling ... ticket"
	"same class/victim/tier as the already-submitted",
	"re-demonstrat", // "re-demonstrating"/"re-demonstrated" the already-packaged mechanic (matches -ing/-ed)
}

// noteAdmitsSubmittedDuplicate reports whether an attempt note self-admits that the finding is the
// same already-submitted / rejected / packaged bug (a re-fire), so Observe can bank reward 0
// without waiting for a per-alias denylist token to be added after the reward already leaked.
func noteAdmitsSubmittedDuplicate(note string) bool {
	if note == "" {
		return false
	}
	n := strings.ToLower(note)
	// Do not re-trigger on the gate's own downgrade annotation (it appends "— downgraded]").
	if strings.Contains(n, "— downgraded]") || strings.Contains(n, "-- downgraded]") {
		return false
	}
	for _, m := range duplicateSelfAdmissionMarkers {
		if strings.Contains(n, m) {
			return true
		}
	}
	return false
}
