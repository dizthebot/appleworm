package intelligence

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const DefaultAppleResearchIntelPath = "data/intel/apple_research_intel.json"
const DefaultAppleResearchIntelStatePath = "data/intel/apple_research_state.json"
const DefaultAppleResearchIntelRefreshLedgerPath = "data/intel/apple_research_refresh_ledger.json"

// OperatorManualLeadSourceID owns cues the operator seeds from memory (confirmed-live leads that
// never came through a feed). The Apple-CVE/advisory generators never emit under this source, so
// its cues survive every MergeGeneratedSourceRetiring regeneration, and the scout lane admits them
// by provenance instead of a human-approved refresh-ledger row (operator provenance IS approval).
const OperatorManualLeadSourceID = "operator-manual-lead"

// ResearchIntelCueOperatorSeeded reports whether a cue is an operator-seeded manual lead.
func ResearchIntelCueOperatorSeeded(cue ResearchIntelCue) bool {
	return researchIntelCueOwnedBySourceID(cue, OperatorManualLeadSourceID)
}

type ResearchIntelManifest struct {
	Version   string                `json:"version"`
	UpdatedAt string                `json:"updated_at"`
	Sources   []ResearchIntelSource `json:"sources"`
	Cues      []ResearchIntelCue    `json:"cues"`
}

type ResearchIntelSource struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	URL      string   `json:"url"`
	Type     string   `json:"type"`
	Trust    string   `json:"trust"`
	Refresh  string   `json:"refresh"`
	Tags     []string `json:"tags,omitempty"`
	Notes    string   `json:"notes,omitempty"`
	LastSeen string   `json:"last_seen,omitempty"`
}

type ResearchIntelCue struct {
	ID        string  `json:"id"`
	Title     string  `json:"title"`
	Status    string  `json:"status,omitempty"`
	Priority  float64 `json:"priority"`
	Component string  `json:"component"`
	Boundary  string  `json:"boundary"`
	BugClass  string  `json:"bug_class"`
	// BugClassSource records how BugClass was derived: "title-inferred" (keyword match on a
	// feed title/summary, never vetted), "typed-mark" (operator/actuator set it). Gates key off
	// this field instead of the class text so an unvetted keyword hit cannot admit a cue.
	BugClassSource string `json:"bug_class_source,omitempty"`
	Primitive      string `json:"primitive"`
	AttackerModel  string `json:"attacker_model"`
	Preconditions  string `json:"preconditions"`
	HarnessIdea    string `json:"harness_idea"`
	// HarnessCmd is a concrete, ready-to-run command for a STAGED harness (compiled binary +
	// verify-vm invocation), set by `research-intel seed -harness-cmd`. When present, the lead's
	// scout row runs it instead of asking the hunter to rebuild from scratch — the operator/RE ->
	// execution bridge (2026-10-16, after the srvsvc DCE-RPC harness was hand-built + hand-run).
	HarnessCmd          string   `json:"harness_cmd,omitempty"`
	ArtifactRequirement string   `json:"artifact_requirement"`
	RejectionRisk       string   `json:"rejection_risk"`
	SourceIDs           []string `json:"source_ids"`
	URLs                []string `json:"urls"`
	Tags                []string `json:"tags,omitempty"`
	// YieldTier is the STRUCTURED payout tier (S|A|B|C|D). The scorer used to derive this by
	// keyword-matching every other field joined into one lowercase blob, so an incidental word
	// anywhere in a cue moved its tier, and renaming a component silently reclassified it.
	// Producers set this; the classifier is only a fallback for cues that predate the field.
	YieldTier string `json:"yield_tier,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type ResearchIntelRefreshLedger struct {
	Version   string                    `json:"version"`
	UpdatedAt string                    `json:"updated_at"`
	Entries   []ResearchIntelRefreshRow `json:"entries"`
}

type ResearchIntelRefreshRow struct {
	SourceID         string   `json:"source_id"`
	URL              string   `json:"url"`
	LastFetched      string   `json:"last_fetched"`
	Trust            string   `json:"trust"`
	ExtractedCues    []string `json:"extracted_cues"`
	HumanApproved    bool     `json:"human_approved"`
	MachineGenerated bool     `json:"machine_generated,omitempty"`
	Notes            string   `json:"notes,omitempty"`
}

func (c ResearchIntelCue) LeadKey() string {
	return "research-intel-" + c.ID
}

func (c ResearchIntelCue) EffectiveStatus(state *ResearchIntelState) string {
	if state != nil && state.Cues != nil {
		if st, ok := state.Cues[c.ID]; ok && strings.TrimSpace(st.Status) != "" {
			return normalizeResearchIntelStatus(st.Status)
		}
	}
	return normalizeResearchIntelStatus(c.Status)
}

func (c ResearchIntelCue) hasTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "" {
		return true
	}
	for _, t := range c.Tags {
		if strings.ToLower(strings.TrimSpace(t)) == tag {
			return true
		}
	}
	return false
}

func (c ResearchIntelCue) hasSource(sourceID string) bool {
	sourceID = strings.ToLower(strings.TrimSpace(sourceID))
	if sourceID == "" {
		return true
	}
	for _, id := range c.SourceIDs {
		if strings.ToLower(strings.TrimSpace(id)) == sourceID {
			return true
		}
	}
	return false
}

type ResearchIntelState struct {
	UpdatedAt string                          `json:"updated_at"`
	Cues      map[string]ResearchIntelCueMark `json:"cues"`
}

type ResearchIntelCueMark struct {
	Status         string `json:"status"`
	Evidence       string `json:"evidence,omitempty"`
	EvidenceSHA256 string `json:"evidence_sha256,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

type ResearchIntelQuery struct {
	Status    string
	Tag       string
	SourceID  string
	Component string
	Limit     int
}

type ResearchIntelSummary struct {
	UpdatedAt string         `json:"updated_at"`
	Sources   int            `json:"sources"`
	Cues      int            `json:"cues"`
	Statuses  map[string]int `json:"statuses"`
	Tags      map[string]int `json:"tags"`
}

func LoadResearchIntel(path string) (*ResearchIntelManifest, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var manifest ResearchIntelManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse research intel %s: %w", path, err)
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func SaveResearchIntel(path string, manifest *ResearchIntelManifest) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelPath
	}
	if manifest == nil {
		manifest = &ResearchIntelManifest{}
	}
	if strings.TrimSpace(manifest.Version) == "" {
		manifest.Version = "1"
	}
	manifest.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := manifest.Validate(); err != nil {
		return err
	}
	var raw bytes.Buffer
	encoder := json.NewEncoder(&raw)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(manifest); err != nil {
		return err
	}
	return atomicWriteResearchIntelFile(path, raw.Bytes(), 0o640)
}

func (m *ResearchIntelManifest) Validate() error {
	if m == nil {
		return fmt.Errorf("research intel manifest is nil")
	}
	seenSources := map[string]bool{}
	for _, source := range m.Sources {
		id := strings.TrimSpace(source.ID)
		if id == "" {
			return fmt.Errorf("research intel source missing id")
		}
		if seenSources[id] {
			return fmt.Errorf("duplicate research intel source %q", id)
		}
		seenSources[id] = true
		if strings.TrimSpace(source.URL) == "" {
			return fmt.Errorf("research intel source %q missing url", id)
		}
	}
	seenCues := map[string]bool{}
	for _, cue := range m.Cues {
		id := strings.TrimSpace(cue.ID)
		if id == "" {
			return fmt.Errorf("research intel cue missing id")
		}
		if seenCues[id] {
			return fmt.Errorf("duplicate research intel cue %q", id)
		}
		seenCues[id] = true
		// A cue with no source is unprovenanced: nothing records where the claim
		// came from, so it can never be re-derived, re-checked, or aged out with
		// its source. `research-intel verify` has always reported this, but the
		// WRITE path did not, so a producer could mint a row the verifier then
		// failed on forever -- a permanent doctor/self-audit CRIT that no
		// deterministic repair could clear. Reject it at the producer instead.
		if len(cue.SourceIDs) == 0 {
			return fmt.Errorf("research intel cue %q missing source_ids: every cue must name the source it was derived from", id)
		}
		for _, sourceID := range cue.SourceIDs {
			if !seenSources[sourceID] {
				return fmt.Errorf("research intel cue %q references unknown source %q", id, sourceID)
			}
		}
		if strings.TrimSpace(cue.Title) == "" || strings.TrimSpace(cue.Component) == "" || strings.TrimSpace(cue.ArtifactRequirement) == "" {
			return fmt.Errorf("research intel cue %q missing title/component/artifact requirement", id)
		}
	}
	return nil
}

// MergeGeneratedSource refreshes a generated source WITHOUT deleting owned cues the
// generator did not re-emit.
//
// UpsertGeneratedSource is a full replace: every cue owned by the source is dropped and
// rebuilt from the caller's slice. That is only sound when the generator's input is
// COMPLETE. The apple-cves feed regenerates its cues from whatever the local CVE store
// currently holds, so running a windowed sync (`-since-days N`) against a store narrower
// than the one the manifest was built from silently destroys every cue derived from the
// rows outside that window. A real run on 2026-09-04 deleted 2,737 historical
// apple-cve-miss-review cues that way -- work items that were still valid, because an
// advisory never becomes un-published.
//
// Use this for any generator whose emitted set is a WINDOW over a permanent corpus.
// Reserve UpsertGeneratedSource for generators whose input is authoritative and complete.
func (m *ResearchIntelManifest) MergeGeneratedSource(source ResearchIntelSource, cues []ResearchIntelCue) (updated int, added int, err error) {
	updated, added, _, err = m.MergeGeneratedSourceRetiring(source, cues, nil)
	return updated, added, err
}

// MergeGeneratedSourceRetiring is MergeGeneratedSource plus row-scoped retirement.
//
// retiredIDs names owned cues whose backing row the generator EXAMINED this pass and
// found no longer qualifying (for example an apple-cve miss-review cue whose
// miss_review_status closed). Absence from the emitted set is never enough to drop a
// cue -- that is the windowed-sync data-loss bug above -- but positive evidence from
// the row itself is. A retired cue is dropped only while it is still at an untouched
// generator default status; any cue a human or actuator advanced is carried forward.
func (m *ResearchIntelManifest) MergeGeneratedSourceRetiring(source ResearchIntelSource, cues []ResearchIntelCue, retiredIDs []string) (updated int, added int, retired int, err error) {
	if m == nil {
		return 0, 0, 0, fmt.Errorf("research intel manifest is nil")
	}
	retire := make(map[string]bool, len(retiredIDs))
	for _, id := range retiredIDs {
		if id = strings.TrimSpace(id); id != "" {
			retire[id] = true
		}
	}
	existing := make(map[string]int, len(m.Cues))
	for i, cue := range m.Cues {
		id := strings.TrimSpace(cue.ID)
		if id != "" {
			existing[id] = i
		}
	}
	// Compare CONTENT, not just id presence. A generator over a permanent corpus re-emits
	// every cue it owns on every pass; if the emitted bytes are identical the merge must be a
	// true no-op. Counting a re-emit as an "update" made a scheduled reprojection report
	// ~8.4k changes per pass (so it could never show the no-change delta a loop needs), and
	// whatever the caller stamped into UpdatedAt churned the tracked manifest on every run.
	cues = researchIntelPreserveUnchangedCues(existing, m.Cues, cues, &updated, &added)
	// Carry forward every owned cue the generator did not re-emit, so the replace inside
	// UpsertGeneratedSource cannot drop it.
	carried := make([]ResearchIntelCue, 0, len(m.Cues))
	emitted := make(map[string]bool, len(cues))
	for _, cue := range cues {
		emitted[strings.TrimSpace(cue.ID)] = true
	}
	for _, cue := range m.Cues {
		if !researchIntelCueOwnedBySourceID(cue, source.ID) {
			continue
		}
		if emitted[strings.TrimSpace(cue.ID)] {
			continue
		}
		if retire[strings.TrimSpace(cue.ID)] && researchIntelCueUntouchedGeneratorStatus(cue.Status) {
			retired++
			continue
		}
		carried = append(carried, cue)
	}
	if _, _, err := m.UpsertGeneratedSource(source, append(append([]ResearchIntelCue(nil), cues...), carried...)); err != nil {
		return updated, added, retired, err
	}
	return updated, added, retired, nil
}

// AppendFeedCues adds feed-discovered sources and cues without rewriting anything already in
// the manifest. Feed ingestion only proposes NEW items (the ingester dedupes on cue URL), so
// an id collision means a curated or previously merged entry owns that id, and it wins: its
// metadata and status can carry operator or actuator decisions a feed copy does not. The
// manifest is left unchanged when the result would not validate.
func (m *ResearchIntelManifest) AppendFeedCues(sources []ResearchIntelSource, cues []ResearchIntelCue) (sourcesAdded int, cuesAdded int, err error) {
	if m == nil {
		return 0, 0, fmt.Errorf("research intel manifest is nil")
	}
	next := *m
	next.Sources = append([]ResearchIntelSource(nil), m.Sources...)
	next.Cues = append([]ResearchIntelCue(nil), m.Cues...)
	haveSource := make(map[string]bool, len(next.Sources))
	for _, source := range next.Sources {
		haveSource[strings.TrimSpace(source.ID)] = true
	}
	haveCue := make(map[string]bool, len(next.Cues))
	for _, cue := range next.Cues {
		haveCue[strings.TrimSpace(cue.ID)] = true
	}
	for _, source := range sources {
		id := strings.TrimSpace(source.ID)
		if id == "" || haveSource[id] {
			continue
		}
		haveSource[id] = true
		next.Sources = append(next.Sources, source)
		sourcesAdded++
	}
	for _, cue := range cues {
		id := strings.TrimSpace(cue.ID)
		if id == "" || haveCue[id] {
			continue
		}
		haveCue[id] = true
		next.Cues = append(next.Cues, cue)
		cuesAdded++
	}
	if err := next.Validate(); err != nil {
		return 0, 0, err
	}
	*m = next
	return sourcesAdded, cuesAdded, nil
}

// researchIntelPreserveUnchangedCues tallies emitted cues as added vs updated, and rewrites
// an existing cue's UpdatedAt back to its stored value when nothing BUT the timestamp differs.
//
// The comparison runs on the cue exactly as UpsertGeneratedSource will normalize it (source id
// and tags unioned, trimmed), so it tracks what would actually be written rather than the raw
// generator struct. Keeping the stored stamp is what makes a scheduled reprojection converge:
// otherwise every pass touches every owned cue and the tracked manifest churns forever.
func researchIntelPreserveUnchangedCues(existing map[string]int, stored []ResearchIntelCue, cues []ResearchIntelCue, updated, added *int) []ResearchIntelCue {
	for i := range cues {
		idx, ok := existing[strings.TrimSpace(cues[i].ID)]
		if !ok {
			*added++
			continue
		}
		before := stored[idx]
		// Normalize the way the writer will, so the comparison is against the post-write shape.
		after := cues[i]
		after.SourceIDs = uniqueStrings(append([]string(nil), after.SourceIDs...))
		after.Tags = uniqueLowerStrings(after.Tags)
		before.SourceIDs = uniqueStrings(append([]string(nil), before.SourceIDs...))
		before.Tags = uniqueLowerStrings(before.Tags)
		after.UpdatedAt = ""
		before.UpdatedAt = ""
		if researchIntelCueContentEqual(before, after) {
			cues[i].UpdatedAt = stored[idx].UpdatedAt
			continue
		}
		*updated++
	}
	return cues
}

// researchIntelCueContentEqual compares every field EXCEPT UpdatedAt. Field-by-field rather
// than reflect.DeepEqual so a newly added field is a deliberate decision here instead of
// silently starting (or stopping) to count as churn.
func researchIntelCueContentEqual(a, b ResearchIntelCue) bool {
	return a.ID == b.ID &&
		a.Title == b.Title &&
		a.Status == b.Status &&
		a.Priority == b.Priority &&
		a.Component == b.Component &&
		a.Boundary == b.Boundary &&
		a.BugClass == b.BugClass &&
		a.BugClassSource == b.BugClassSource &&
		a.Primitive == b.Primitive &&
		a.AttackerModel == b.AttackerModel &&
		a.Preconditions == b.Preconditions &&
		a.HarnessIdea == b.HarnessIdea &&
		a.HarnessCmd == b.HarnessCmd &&
		a.ArtifactRequirement == b.ArtifactRequirement &&
		a.RejectionRisk == b.RejectionRisk &&
		a.YieldTier == b.YieldTier &&
		strings.Join(a.SourceIDs, "\x00") == strings.Join(b.SourceIDs, "\x00") &&
		strings.Join(a.URLs, "\x00") == strings.Join(b.URLs, "\x00") &&
		strings.Join(a.Tags, "\x00") == strings.Join(b.Tags, "\x00")
}

// researchIntelCueUntouchedGeneratorStatus reports whether a cue still carries a status
// only a generator assigns, i.e. no human or actuator has advanced it.
func researchIntelCueUntouchedGeneratorStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "needs-run", "new":
		return true
	}
	return false
}

func (m *ResearchIntelManifest) UpsertGeneratedSource(source ResearchIntelSource, cues []ResearchIntelCue) (removed int, added int, err error) {
	if m == nil {
		return 0, 0, fmt.Errorf("research intel manifest is nil")
	}
	source.ID = strings.TrimSpace(source.ID)
	if source.ID == "" {
		return 0, 0, fmt.Errorf("generated research intel source missing id")
	}
	if strings.TrimSpace(source.URL) == "" {
		return 0, 0, fmt.Errorf("generated research intel source %q missing url", source.ID)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(source.LastSeen) == "" {
		source.LastSeen = now
	}
	source.Tags = uniqueLowerStrings(source.Tags)
	m.Version = "1"
	m.UpdatedAt = now
	replacedSource := false
	for i := range m.Sources {
		if strings.TrimSpace(m.Sources[i].ID) == source.ID {
			m.Sources[i] = source
			replacedSource = true
			break
		}
	}
	if !replacedSource {
		m.Sources = append(m.Sources, source)
	}

	kept := make([]ResearchIntelCue, 0, len(m.Cues)+len(cues))
	for _, cue := range m.Cues {
		if researchIntelCueOwnedBySourceID(cue, source.ID) {
			removed++
			continue
		}
		kept = append(kept, cue)
	}
	sort.SliceStable(cues, func(i, j int) bool {
		if cues[i].Priority != cues[j].Priority {
			return cues[i].Priority > cues[j].Priority
		}
		return cues[i].ID < cues[j].ID
	})
	for i := range cues {
		if strings.TrimSpace(cues[i].UpdatedAt) == "" {
			cues[i].UpdatedAt = now
		}
		cues[i].SourceIDs = uniqueStrings(append(cues[i].SourceIDs, source.ID))
		cues[i].Tags = uniqueLowerStrings(cues[i].Tags)
		kept = append(kept, cues[i])
	}
	m.Cues = kept
	if err := m.Validate(); err != nil {
		return removed, len(cues), err
	}
	return removed, len(cues), nil
}

func researchIntelCueOwnedBySourceID(cue ResearchIntelCue, sourceID string) bool {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return false
	}
	found := false
	for _, id := range cue.SourceIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if id != sourceID {
			return false
		}
		found = true
	}
	return found
}

func LoadResearchIntelRefreshLedger(path string) (*ResearchIntelRefreshLedger, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelRefreshLedgerPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ledger ResearchIntelRefreshLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse research intel refresh ledger %s: %w", path, err)
	}
	if err := ledger.Validate(); err != nil {
		return nil, err
	}
	return &ledger, nil
}

func SaveResearchIntelRefreshLedger(path string, ledger *ResearchIntelRefreshLedger) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelRefreshLedgerPath
	}
	if ledger == nil {
		ledger = &ResearchIntelRefreshLedger{}
	}
	if strings.TrimSpace(ledger.Version) == "" {
		ledger.Version = "1"
	}
	ledger.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := ledger.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteResearchIntelFile(path, append(raw, '\n'), 0o640)
}

func (l *ResearchIntelRefreshLedger) Validate() error {
	if l == nil {
		return fmt.Errorf("research intel refresh ledger is nil")
	}
	seen := map[string]bool{}
	for _, row := range l.Entries {
		id := strings.TrimSpace(row.SourceID)
		if id == "" {
			return fmt.Errorf("research intel refresh ledger row missing source_id")
		}
		if seen[id] {
			return fmt.Errorf("duplicate research intel refresh ledger source %q", id)
		}
		seen[id] = true
		if strings.TrimSpace(row.URL) == "" {
			return fmt.Errorf("research intel refresh ledger source %q missing url", id)
		}
		if strings.TrimSpace(row.LastFetched) == "" {
			return fmt.Errorf("research intel refresh ledger source %q missing last_fetched", id)
		}
		if strings.TrimSpace(row.Trust) == "" {
			return fmt.Errorf("research intel refresh ledger source %q missing trust", id)
		}
		if !row.HumanApproved && !row.MachineGenerated {
			return fmt.Errorf("research intel refresh ledger source %q not human_approved or machine_generated", id)
		}
		if len(row.ExtractedCues) == 0 && !row.MachineGenerated {
			return fmt.Errorf("research intel refresh ledger source %q missing extracted_cues", id)
		}
	}
	return nil
}

func (l *ResearchIntelRefreshLedger) UpsertRow(row ResearchIntelRefreshRow) error {
	if l == nil {
		return fmt.Errorf("research intel refresh ledger is nil")
	}
	row.SourceID = strings.TrimSpace(row.SourceID)
	if row.SourceID == "" {
		return fmt.Errorf("research intel refresh ledger row missing source_id")
	}
	if strings.TrimSpace(row.LastFetched) == "" {
		row.LastFetched = time.Now().UTC().Format(time.RFC3339)
	}
	row.ExtractedCues = uniqueStrings(row.ExtractedCues)
	l.Version = "1"
	l.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	for i := range l.Entries {
		if strings.TrimSpace(l.Entries[i].SourceID) == row.SourceID {
			l.Entries[i] = row
			return l.Validate()
		}
	}
	l.Entries = append(l.Entries, row)
	return l.Validate()
}

// MergeFeedRows records one feed-ingest pass. A source new to the ledger gets a
// machine-generated row (an automated fetch, not a human approval; a dedup-only pass that
// extracts nothing is still a valid fetch record). An existing row keeps its URL, trust and
// approval and only records the fetch time and any newly extracted cue ids, so an ingest pass
// can never downgrade a curated row. The ledger is left unchanged when the result would not
// validate.
func (l *ResearchIntelRefreshLedger) MergeFeedRows(rows []ResearchIntelRefreshRow) error {
	if l == nil {
		return fmt.Errorf("research intel refresh ledger is nil")
	}
	next := *l
	next.Entries = append([]ResearchIntelRefreshRow(nil), l.Entries...)
	index := make(map[string]int, len(next.Entries))
	for i, row := range next.Entries {
		index[strings.TrimSpace(row.SourceID)] = i
	}
	for _, row := range rows {
		id := strings.TrimSpace(row.SourceID)
		if id == "" {
			return fmt.Errorf("research intel refresh ledger row missing source_id")
		}
		fetched := strings.TrimSpace(row.LastFetched)
		if fetched == "" {
			fetched = time.Now().UTC().Format(time.RFC3339)
		}
		if i, ok := index[id]; ok {
			cur := next.Entries[i]
			cur.LastFetched = fetched
			cur.ExtractedCues = uniqueStrings(append(append([]string(nil), cur.ExtractedCues...), row.ExtractedCues...))
			next.Entries[i] = cur
			continue
		}
		row.SourceID = id
		row.LastFetched = fetched
		if strings.TrimSpace(row.Trust) == "" {
			row.Trust = "low"
		}
		row.HumanApproved = false
		row.MachineGenerated = true
		row.ExtractedCues = uniqueStrings(row.ExtractedCues)
		index[id] = len(next.Entries)
		next.Entries = append(next.Entries, row)
	}
	if err := next.Validate(); err != nil {
		return err
	}
	next.Version = "1"
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	*l = next
	return nil
}

func EmptyResearchIntelManifest() *ResearchIntelManifest {
	return &ResearchIntelManifest{
		Version:   "1",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Sources:   []ResearchIntelSource{},
		Cues:      []ResearchIntelCue{},
	}
}

func EmptyResearchIntelRefreshLedger() *ResearchIntelRefreshLedger {
	return &ResearchIntelRefreshLedger{
		Version:   "1",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Entries:   []ResearchIntelRefreshRow{},
	}
}

func LoadResearchIntelState(path string) (*ResearchIntelState, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelStatePath
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &ResearchIntelState{Cues: map[string]ResearchIntelCueMark{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var state ResearchIntelState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse research intel state %s: %w", path, err)
	}
	if state.Cues == nil {
		state.Cues = map[string]ResearchIntelCueMark{}
	}
	return &state, nil
}

func SaveResearchIntelState(path string, state *ResearchIntelState) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelStatePath
	}
	if state == nil {
		state = &ResearchIntelState{Cues: map[string]ResearchIntelCueMark{}}
	}
	if state.Cues == nil {
		state.Cues = map[string]ResearchIntelCueMark{}
	}
	state.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return atomicWriteResearchIntelFile(path, append(raw, '\n'), 0o640)
}

func (s *ResearchIntelState) Mark(id, status, evidence string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("research intel cue id required")
	}
	check, err := CheckResearchIntelMarkEvidence(status, evidence)
	if err != nil {
		return err
	}
	if s.Cues == nil {
		s.Cues = map[string]ResearchIntelCueMark{}
	}
	s.Cues[id] = ResearchIntelCueMark{
		Status:         normalizeResearchIntelStatus(status),
		Evidence:       strings.TrimSpace(evidence),
		EvidenceSHA256: check.SHA256,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	return nil
}

type ResearchIntelMarkEvidenceCheck struct {
	Path    string
	SHA256  string
	Warning string
}

func CheckResearchIntelMarkEvidence(status, evidence string) (ResearchIntelMarkEvidenceCheck, error) {
	var check ResearchIntelMarkEvidenceCheck
	path, ok := researchIntelEvidencePathToken(evidence)
	if !ok {
		return check, nil
	}
	check.Path = path
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) && !researchIntelTerminalStatus(status) {
			check.Warning = fmt.Sprintf("warning: evidence path %q does not exist; non-terminal mark recorded without evidence_sha256", path)
			return check, nil
		}
		if os.IsNotExist(err) {
			return check, fmt.Errorf("terminal research intel mark %q requires existing evidence path %q", normalizeResearchIntelStatus(status), path)
		}
		return check, fmt.Errorf("stat research intel evidence path %q: %w", path, err)
	}
	if info.IsDir() {
		if !researchIntelTerminalStatus(status) {
			check.Warning = fmt.Sprintf("warning: evidence path %q is a directory; non-terminal mark recorded without evidence_sha256", path)
			return check, nil
		}
		return check, fmt.Errorf("terminal research intel mark %q requires regular evidence file %q", normalizeResearchIntelStatus(status), path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return check, fmt.Errorf("read research intel evidence path %q: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	check.SHA256 = fmt.Sprintf("%x", sum)
	if researchIntelTerminalStatus(status) && researchIntelScratchEvidencePath(path) {
		check.Warning = fmt.Sprintf("warning: terminal research intel mark cites scratch evidence path %q; prefer submissions/, data/, or retained lead evidence", path)
	}
	return check, nil
}

func researchIntelTerminalStatus(status string) bool {
	switch normalizeResearchIntelStatus(status) {
	case "covered", "dead", "submitted":
		return true
	default:
		return false
	}
}

func researchIntelEvidencePathToken(evidence string) (string, bool) {
	token := strings.TrimSpace(evidence)
	if token == "" || strings.ContainsAny(token, "\n\r") {
		return "", false
	}
	if left, _, ok := strings.Cut(token, ": "); ok {
		token = strings.TrimSpace(left)
	}
	if token == "" {
		return "", false
	}
	if filepath.IsAbs(token) {
		return filepath.Clean(token), true
	}
	clean := filepath.Clean(token)
	if strings.HasPrefix(clean, ".."+string(filepath.Separator)) || clean == ".." {
		return clean, true
	}
	if strings.HasPrefix(clean, "."+string(filepath.Separator)) {
		return clean, true
	}
	if !strings.Contains(clean, string(filepath.Separator)) {
		return "", false
	}
	return clean, researchIntelRepoRelativePathRoot(clean)
}

func researchIntelRepoRelativePathRoot(path string) bool {
	root := path
	if idx := strings.Index(root, string(filepath.Separator)); idx >= 0 {
		root = root[:idx]
	}
	switch root {
	case "apple", "cmd", "config", "data", "docs", "findings", "internal", "logs", "runner", "scripts", "skills", "submissions", "work":
		return true
	default:
		return false
	}
}

func researchIntelScratchEvidencePath(path string) bool {
	clean := filepath.Clean(path)
	sep := string(filepath.Separator)
	if filepath.IsAbs(clean) {
		cwd, err := os.Getwd()
		if err == nil {
			if rel, relErr := filepath.Rel(cwd, clean); relErr == nil {
				clean = rel
			}
		}
	}
	if strings.HasPrefix(clean, "work"+sep+"leads"+sep) && strings.Contains(clean, sep+"evidence"+sep) {
		return false
	}
	return clean == "work" || strings.HasPrefix(clean, "work"+sep)
}

func (m *ResearchIntelManifest) Summary(state *ResearchIntelState) ResearchIntelSummary {
	out := ResearchIntelSummary{
		UpdatedAt: m.UpdatedAt,
		Sources:   len(m.Sources),
		Cues:      len(m.Cues),
		Statuses:  map[string]int{},
		Tags:      map[string]int{},
	}
	for _, cue := range m.Cues {
		out.Statuses[cue.EffectiveStatus(state)]++
		for _, tag := range cue.Tags {
			tag = strings.ToLower(strings.TrimSpace(tag))
			if tag != "" {
				out.Tags[tag]++
			}
		}
	}
	return out
}

func (m *ResearchIntelManifest) Query(q ResearchIntelQuery, state *ResearchIntelState) []ResearchIntelCue {
	component := strings.ToLower(strings.TrimSpace(q.Component))
	out := make([]ResearchIntelCue, 0, len(m.Cues))
	for _, cue := range m.Cues {
		status := cue.EffectiveStatus(state)
		if !matchesResearchIntelStatus(status, q.Status) {
			continue
		}
		if !cue.hasTag(q.Tag) {
			continue
		}
		if !cue.hasSource(q.SourceID) {
			continue
		}
		if component != "" && !strings.Contains(strings.ToLower(cue.Component), component) && !strings.Contains(strings.ToLower(cue.Boundary), component) {
			continue
		}
		cue.Status = status
		out = append(out, cue)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		if out[i].UpdatedAt != out[j].UpdatedAt {
			return out[i].UpdatedAt > out[j].UpdatedAt
		}
		return out[i].ID < out[j].ID
	})
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out
}

func normalizeResearchIntelStatus(status string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "todo", "untried":
		return "new"
	case "active", "in-progress", "in_progress":
		return "researching"
	case "needs-run", "needs_run", "needs-runtime", "needs_runtime":
		return "needs-run"
	case "done", "checked":
		return "covered"
	case "neg", "rejected":
		return "dead"
	default:
		return status
	}
}

func matchesResearchIntelStatus(actual, filter string) bool {
	actual = normalizeResearchIntelStatus(actual)
	filter = normalizeResearchIntelStatus(filter)
	switch filter {
	case "", "new":
		return actual == "new" || actual == "needs-run" || actual == "researching"
	case "all":
		return true
	case "open":
		return actual != "covered" && actual != "dead" && actual != "submitted" && actual != "deferred"
	default:
		return actual == filter
	}
}

func WithResearchIntelStoreLock(path string, timeout time.Duration, fn func() error) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchIntelPath
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	lockPath := path + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			return fn()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("research intel lock timeout after %s: %s", timeout, lockPath)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func atomicWriteResearchIntelFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// UnionResearchIntel merges rows from a reference manifest into this one, keeping every row
// already present. Live rows WIN on an id collision (the receiver has seen more recent
// generator/lifecycle work), so this is additive-only: it can restore what a prune dropped but
// never rewrites what the runtime has since advanced.
//
// Why this exists: on 2026-10-27 the M2 deploy index-prune (see scripts/deploy-m2.sh
// SOURCE_EXCLUDE_RE + `git clean -dff data/intel`) removed the index entries for
// data/intel/apple_research_intel.json and its refresh ledger. Nothing re-materialized them
// because the deploy tarball deliberately EXCLUDES those two paths, so the next feed cycle hit
// os.ErrNotExist, started from EmptyResearchIntelManifest, and re-created a manifest holding
// only the apple-cve-matrix generator output. 260 curated cues, 170 sources and 156 refresh
// rows vanished while Validate() still passed -- no check compared against a prior shape.
func (m *ResearchIntelManifest) UnionResearchIntel(reference *ResearchIntelManifest) (sourcesAdded int, cuesAdded int, err error) {
	if m == nil || reference == nil {
		return 0, 0, nil
	}
	haveSource := make(map[string]bool, len(m.Sources))
	for _, source := range m.Sources {
		haveSource[strings.TrimSpace(source.ID)] = true
	}
	haveCue := make(map[string]bool, len(m.Cues))
	for _, cue := range m.Cues {
		haveCue[strings.TrimSpace(cue.ID)] = true
	}
	// Sources first: a restored cue references sources that are themselves restored, and
	// Validate rejects a cue pointing at an unknown source.
	for _, source := range reference.Sources {
		id := strings.TrimSpace(source.ID)
		if id == "" || haveSource[id] {
			continue
		}
		m.Sources = append(m.Sources, source)
		haveSource[id] = true
		sourcesAdded++
	}
	for _, cue := range reference.Cues {
		id := strings.TrimSpace(cue.ID)
		if id == "" || haveCue[id] {
			continue
		}
		m.Cues = append(m.Cues, cue)
		haveCue[id] = true
		cuesAdded++
	}
	if sourcesAdded == 0 && cuesAdded == 0 {
		return 0, 0, nil
	}
	if strings.TrimSpace(m.Version) == "" {
		m.Version = "1"
	}
	if err := m.Validate(); err != nil {
		return sourcesAdded, cuesAdded, err
	}
	return sourcesAdded, cuesAdded, nil
}

// UnionResearchIntelRefreshLedger is the ledger counterpart of UnionResearchIntel, keyed by
// source_id. A live row wins, because it carries the most recent refresh timestamps.
func (l *ResearchIntelRefreshLedger) UnionResearchIntelLedger(reference *ResearchIntelRefreshLedger) (added int, err error) {
	if l == nil || reference == nil {
		return 0, nil
	}
	have := make(map[string]bool, len(l.Entries))
	for _, row := range l.Entries {
		have[strings.TrimSpace(row.SourceID)] = true
	}
	for _, row := range reference.Entries {
		id := strings.TrimSpace(row.SourceID)
		if id == "" || have[id] {
			continue
		}
		l.Entries = append(l.Entries, row)
		have[id] = true
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if strings.TrimSpace(l.Version) == "" {
		l.Version = "1"
	}
	return added, nil
}
