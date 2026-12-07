package huntlog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// projectionHeader is embedded in every derived read-model.
type projectionHeader struct {
	ProjectedFrom string `json:"_projected_from"`
	ProjectedAt   string `json:"_projected_at"`
}

// RegisterProjection registers a projection function under name. Projections
// must be registered before Project is called.
func (jl *jsonlLog) RegisterProjection(name string, fn func([]HuntEvent) (any, error)) {
	if jl.projections == nil {
		jl.projections = make(map[string]func([]HuntEvent) (any, error))
	}
	jl.projections[name] = fn
}

// RegisterDefaultProjections installs the canonical APPLEWORM read-model projections.
func (jl *jsonlLog) RegisterDefaultProjections() {
	jl.RegisterProjection("self_audit_state", projectSelfAuditState)
	jl.RegisterProjection("submitted_surfaces", projectSubmittedSurfaces)
	jl.RegisterProjection("focus", projectFocus)
	jl.RegisterProjection("primitive_graph", projectPrimitiveGraph)
	jl.RegisterProjection("review_manifest", projectReviewManifest)
	jl.RegisterProjection("agent_status", projectAgentStatus)
	jl.RegisterProjection("provider_calls", projectProviderCalls)
	jl.RegisterProjection("agent_tasks", projectAgentTasks)
	jl.RegisterProjection("model_bench_runs", projectModelBenchRuns)
}

type reviewManifestDoc struct {
	projectionHeader
	Units           []reviewManifestUnit `json:"units"`
	CompleteUnits   int                  `json:"complete_units"`
	IncompleteUnits int                  `json:"incomplete_units"`
}

type reviewManifestUnit struct {
	CueID            string           `json:"cue_id"`
	LeadID           string           `json:"lead_id"`
	PassID           string           `json:"pass_id"`
	Priority         float64          `json:"priority"`
	Component        string           `json:"component,omitempty"`
	Method           string           `json:"method,omitempty"`
	TargetBuild      string           `json:"target_build"`
	ExpectedArtifact string           `json:"expected_artifact,omitempty"`
	Status           string           `json:"status"`
	Stages           map[string]int64 `json:"stages"`
	MissingStages    []string         `json:"missing_stages,omitempty"`
	Complete         bool             `json:"complete"`
}

func projectReviewManifest(events []HuntEvent) (any, error) {
	units := make(map[string]*reviewManifestUnit)
	hypothesisLead := make(map[string]string)
	for _, event := range events {
		switch EventType(event.Type) {
		case CueQueued:
			var payload CueAdmissionPayload
			if json.Unmarshal(event.Payload, &payload) != nil || payload.CueID == "" || payload.PassID == "" {
				continue
			}
			units[payload.CueID] = &reviewManifestUnit{
				CueID: payload.CueID, LeadID: payload.LeadKey, PassID: payload.PassID,
				Priority: payload.Priority, Component: payload.Component, Method: payload.Method,
				TargetBuild: payload.TargetBuild, ExpectedArtifact: payload.ExpectedArtifact,
				Status: "queued", Stages: map[string]int64{"cue/queued": event.Seq},
			}
		case ThreatModelRecorded:
			var payload ThreatModelPayload
			if json.Unmarshal(event.Payload, &payload) == nil && reviewManifestProvenanceCurrent(units, payload.LeadID, payload.Provenance) {
				recordReviewManifestStage(units, payload.LeadID, "threat_model/recorded", event.Seq)
			}
		case EntryPointDiscovered:
			var payload EntryPointPayload
			if json.Unmarshal(event.Payload, &payload) == nil && reviewManifestProvenanceCurrent(units, payload.LeadID, payload.Provenance) {
				recordReviewManifestStage(units, payload.LeadID, "entrypoint/discovered", event.Seq)
			}
		case ContextEnriched:
			var payload ContextEnrichmentPayload
			if json.Unmarshal(event.Payload, &payload) == nil && reviewManifestProvenanceCurrent(units, payload.LeadID, payload.Provenance) {
				recordReviewManifestStage(units, payload.LeadID, "context/enriched", event.Seq)
			}
		case HypothesisGenerated:
			var payload HypothesisPayload
			if json.Unmarshal(event.Payload, &payload) == nil && reviewManifestProvenanceCurrent(units, payload.LeadID, payload.Provenance) {
				hypothesisLead[payload.HypothesisID] = payload.LeadID
				recordReviewManifestStage(units, payload.LeadID, "hypothesis/generated", event.Seq)
			}
		case HypothesisValidated:
			var payload HypothesisValidationPayload
			if json.Unmarshal(event.Payload, &payload) != nil {
				continue
			}
			leadID := hypothesisLead[payload.HypothesisID]
			if independentReviewManifestValidator(payload.ValidatorRole) && len(payload.EvidenceRefs) > 0 && reviewManifestProvenanceCurrent(units, leadID, payload.Provenance) {
				recordReviewManifestStage(units, leadID, "hypothesis/validated", event.Seq)
			}
		case CueDeferred, CueDead:
			var payload CuePayload
			if json.Unmarshal(event.Payload, &payload) == nil && units[payload.CueID] != nil {
				if EventType(event.Type) == CueDeferred {
					units[payload.CueID].Status = "deferred"
				} else {
					units[payload.CueID].Status = "dead"
				}
			}
		case VerdictRecorded:
			var payload VerdictPayload
			if json.Unmarshal(event.Payload, &payload) == nil && units[payload.CueID] != nil && payload.Status != "" {
				units[payload.CueID].Status = payload.Status
			}
		}
	}

	required := []string{"cue/queued", "threat_model/recorded", "entrypoint/discovered", "context/enriched", "hypothesis/generated", "hypothesis/validated"}
	doc := reviewManifestDoc{projectionHeader: nowHeader(), Units: make([]reviewManifestUnit, 0, len(units))}
	for _, unit := range units {
		var previous int64
		for _, stage := range required {
			seq := unit.Stages[stage]
			if seq == 0 {
				unit.MissingStages = append(unit.MissingStages, stage)
				continue
			}
			if previous > 0 && seq <= previous {
				unit.MissingStages = append(unit.MissingStages, stage+":out-of-order")
			}
			previous = seq
		}
		unit.Complete = len(unit.MissingStages) == 0
		if unit.Complete {
			doc.CompleteUnits++
		} else {
			doc.IncompleteUnits++
		}
		doc.Units = append(doc.Units, *unit)
	}
	sort.Slice(doc.Units, func(i, j int) bool {
		if doc.Units[i].Priority != doc.Units[j].Priority {
			return doc.Units[i].Priority > doc.Units[j].Priority
		}
		return doc.Units[i].CueID < doc.Units[j].CueID
	})
	return doc, nil
}

func reviewManifestProvenanceCurrent(units map[string]*reviewManifestUnit, leadID string, provenance ReviewProvenance) bool {
	for _, unit := range units {
		if unit.LeadID != leadID {
			continue
		}
		return strings.TrimSpace(provenance.SourceRoot) != "" &&
			strings.TrimSpace(provenance.SourceRev) != "" &&
			strings.TrimSpace(provenance.TargetBuild) == strings.TrimSpace(unit.TargetBuild) &&
			strings.EqualFold(strings.TrimSpace(provenance.ProvenanceMode), "current")
	}
	return false
}

func recordReviewManifestStage(units map[string]*reviewManifestUnit, leadID, stage string, seq int64) {
	for _, unit := range units {
		if unit.LeadID == leadID && unit.Stages[stage] == 0 {
			unit.Stages[stage] = seq
		}
	}
}

func independentReviewManifestValidator(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "", "maker", "researcher", "generator", "worker":
		return false
	default:
		return true
	}
}

func nowHeader() projectionHeader {
	return projectionHeader{
		ProjectedFrom: "data/hunt_events.jsonl",
		ProjectedAt:   time.Now().UTC().Format(time.RFC3339),
	}
}

// projectSelfAuditState takes the latest audit/tick payload as the authoritative
// state. The payload is re-marshaled through json.RawMessage so any extra fields
// in the original payload are preserved.
func projectSelfAuditState(events []HuntEvent) (any, error) {
	var latest json.RawMessage
	for _, ev := range events {
		if ev.Type == string(AuditTick) {
			latest = ev.Payload
		}
	}
	if latest == nil {
		return map[string]any{
			"_projected_from": "data/hunt_events.jsonl",
			"_projected_at":   time.Now().UTC().Format(time.RFC3339),
			"cycle":           -1,
		}, nil
	}

	var body map[string]any
	if err := json.Unmarshal(latest, &body); err != nil {
		return nil, fmt.Errorf("parse audit/tick payload: %w", err)
	}
	header := nowHeader()
	body["_projected_from"] = header.ProjectedFrom
	body["_projected_at"] = header.ProjectedAt
	return body, nil
}

// submittedSurfacesDoc matches the legacy data/submitted_surfaces.json shape.
type submittedSurfacesDoc struct {
	projectionHeader
	Entries []submittedSurfaceEntry `json:"entries"`
}

type submittedSurfaceEntry struct {
	Token  string `json:"token"`
	Reason string `json:"reason,omitempty"`
}

const (
	missingSurfaceSubmittedReason = "legacy surface/submitted event omitted reason; token retained for standing protection"
	missingSubmittedVerdictReason = "legacy submitted verdict omitted reason; token retained for standing protection"
)

// projectSubmittedSurfaces builds the submitted surface list from
// surface/submitted events and verdict/recorded events whose status is
// "submitted". Later events for the same token win.
func projectSubmittedSurfaces(events []HuntEvent) (any, error) {
	type entry struct {
		token  string
		reason string
	}
	entries := make(map[string]entry)

	for _, ev := range events {
		switch ev.Type {
		case string(SurfaceSubmitted):
			var p SurfaceSubmittedPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse surface/submitted payload: %w", err)
			}
			if p.Token == "" {
				continue
			}
			entries[p.Token] = entry{token: p.Token, reason: submittedSurfaceReason(p.Reason, missingSurfaceSubmittedReason)}
		case string(VerdictRecorded):
			var p VerdictPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse verdict/recorded payload: %w", err)
			}
			if p.Status != "submitted" || p.Token == "" {
				continue
			}
			entries[p.Token] = entry{token: p.Token, reason: submittedSurfaceReason(p.Reason, missingSubmittedVerdictReason)}
		case string(SurfaceProtectionRetracted):
			var p SurfaceProtectionRetractionPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse surface/protection-retracted payload: %w", err)
			}
			delete(entries, p.Token)
		}
	}

	// Deterministic order by token.
	var tokens []string
	for t := range entries {
		tokens = append(tokens, t)
	}
	// Preserve insertion order as a secondary sort key by re-scanning events.
	seenOrder := make(map[string]int)
	order := 0
	for _, ev := range events {
		var token string
		switch ev.Type {
		case string(SurfaceSubmitted):
			var p SurfaceSubmittedPayload
			_ = json.Unmarshal(ev.Payload, &p)
			token = p.Token
		case string(VerdictRecorded):
			var p VerdictPayload
			_ = json.Unmarshal(ev.Payload, &p)
			if p.Status == "submitted" {
				token = p.Token
			}
		}
		if token != "" && seenOrder[token] == 0 {
			order++
			seenOrder[token] = order
		}
	}

	doc := submittedSurfacesDoc{
		projectionHeader: nowHeader(),
		Entries:          make([]submittedSurfaceEntry, 0, len(entries)),
	}
	for _, t := range tokens {
		e := entries[t]
		doc.Entries = append(doc.Entries, submittedSurfaceEntry{Token: e.token, Reason: e.reason})
	}
	// Stable deterministic sort: first by insertion order, then token.
	sortSubmittedEntries(doc.Entries, seenOrder)
	return doc, nil
}

// preserveCuratedSubmittedSurfaces keeps rows already in the target ledger that no event
// produced, unless an event retracted that token. The ledger mixes event-derived rows with
// hand-curated precise needles (narrowed tickets, re-fire gates). A pure re-derivation from
// events reaped 12 curated rows on 2026-10-18 (including the AppleRAID volumeCount gate for a
// live ticket) and resurrected the broad tokens they had replaced. Removal must be an explicit
// surface/protection-retracted event, never a side effect of re-projection.
func preserveCuratedSubmittedSurfaces(v any, targetPath string, events []HuntEvent) any {
	doc, ok := v.(submittedSurfacesDoc)
	if !ok {
		return v
	}
	data, err := os.ReadFile(targetPath)
	if err != nil {
		return v
	}
	var existing submittedSurfacesDoc
	if json.Unmarshal(data, &existing) != nil {
		return v
	}
	retracted := make(map[string]bool)
	for _, ev := range events {
		var p struct {
			Token  string `json:"token"`
			Status string `json:"status"`
		}
		_ = json.Unmarshal(ev.Payload, &p)
		switch ev.Type {
		case string(SurfaceProtectionRetracted):
			retracted[p.Token] = true
		case string(SurfaceSubmitted):
			delete(retracted, p.Token)
		case string(VerdictRecorded):
			if p.Status == "submitted" {
				delete(retracted, p.Token)
			}
		}
	}
	have := make(map[string]bool, len(doc.Entries))
	for _, e := range doc.Entries {
		have[e.Token] = true
	}
	for _, e := range existing.Entries {
		t := strings.TrimSpace(e.Token)
		if t == "" || have[e.Token] || retracted[e.Token] {
			continue
		}
		have[e.Token] = true
		doc.Entries = append(doc.Entries, submittedSurfaceEntry{Token: e.Token, Reason: submittedSurfaceReason(e.Reason, missingSurfaceSubmittedReason)})
	}
	return doc
}

func submittedSurfaceReason(reason string, fallback string) string {
	if trimmed := strings.TrimSpace(reason); trimmed != "" {
		return trimmed
	}
	return fallback
}

func sortSubmittedEntries(entries []submittedSurfaceEntry, order map[string]int) {
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			oi, oj := order[entries[i].Token], order[entries[j].Token]
			if oi == 0 {
				oi = len(entries) + 1
			}
			if oj == 0 {
				oj = len(entries) + 1
			}
			swap := oi > oj || (oi == oj && entries[i].Token > entries[j].Token)
			if swap {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
	}
}

// focusDoc matches the legacy data/focus.json shape.
type focusDoc struct {
	projectionHeader
	Focus       string `json:"focus"`
	Reason      string `json:"reason,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
	UpdatedUnix int64  `json:"updated_unix,omitempty"`
	Version     int    `json:"version,omitempty"`
}

// projectFocus returns the most recent focus/rotate payload as the current focus.
func projectFocus(events []HuntEvent) (any, error) {
	var latest *FocusRotatePayload
	for _, ev := range events {
		if ev.Type != string(FocusRotate) {
			continue
		}
		var p FocusRotatePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return nil, fmt.Errorf("parse focus/rotate payload: %w", err)
		}
		latest = &p
	}
	if latest == nil {
		return focusDoc{
			projectionHeader: nowHeader(),
			Focus:            "all",
			Reason:           "default focus (no rotation events)",
		}, nil
	}
	return focusDoc{
		projectionHeader: nowHeader(),
		Focus:            latest.Focus,
		Reason:           latest.Reason,
		UpdatedAt:        latest.UpdatedAt,
		UpdatedUnix:      latest.UpdatedUnix,
		Version:          latest.Version,
	}, nil
}

// primitiveGraphDoc is a derived map of lead -> primitive state. It is a
// read-model only; hunt_events.jsonl remains authoritative.
type primitiveGraphDoc struct {
	projectionHeader
	Leads []primitiveGraphLead `json:"leads"`
}

type primitiveGraphLead struct {
	LeadID                 string                `json:"lead_id"`
	Surface                string                `json:"surface,omitempty"`
	Boundary               string                `json:"boundary,omitempty"`
	Victim                 string                `json:"victim,omitempty"`
	AttackerInput          string                `json:"attacker_input,omitempty"`
	EntryPoints            []primitiveEntryPoint `json:"entrypoints,omitempty"`
	DisasmAnchors          []DisasmAnchor        `json:"disasm_anchors,omitempty"`
	Hypotheses             []primitiveHypothesis `json:"hypotheses,omitempty"`
	Artifacts              []ArtifactPayload     `json:"artifacts,omitempty"`
	Verdict                *VerdictPayload       `json:"verdict,omitempty"`
	Provenance             ReviewProvenance      `json:"provenance,omitempty"`
	LastSeq                int64                 `json:"last_seq"`
	AdmitsVerification     bool                  `json:"admits_verification"`
	Gate0Ready             bool                  `json:"gate0_ready"`
	NeedsRuntimeArtifact   bool                  `json:"needs_runtime_artifact"`
	NeedsProvenanceReplay  bool                  `json:"needs_provenance_replay"`
	Skills                 []string              `json:"skills,omitempty"`
	KnownFPRefs            []string              `json:"known_false_positive_refs,omitempty"`
	PriorArtRefs           []string              `json:"prior_art_refs,omitempty"`
	KnownDuplicateRefs     []string              `json:"known_duplicate_refs,omitempty"`
	AdjacentVariantTargets []string              `json:"adjacent_variant_targets,omitempty"`
}

type primitiveEntryPoint struct {
	EntryPointID string `json:"entrypoint_id"`
	Type         string `json:"type,omitempty"`
	Binary       string `json:"binary,omitempty"`
	Function     string `json:"function,omitempty"`
	Selector     string `json:"selector,omitempty"`
	Listener     string `json:"listener,omitempty"`
}

type primitiveHypothesis struct {
	HypothesisID        string           `json:"hypothesis_id"`
	EntryPointID        string           `json:"entrypoint_id,omitempty"`
	BugClass            string           `json:"bug_class,omitempty"`
	PrimitiveClass      string           `json:"primitive_class,omitempty"`
	TrustedFields       []TrustedField   `json:"trusted_fields,omitempty"`
	Sink                string           `json:"sink,omitempty"`
	CheapFilter         string           `json:"cheap_filter,omitempty"`
	Oracle              string           `json:"oracle,omitempty"`
	ExpectedArtifact    string           `json:"expected_artifact,omitempty"`
	Invariant           string           `json:"invariant,omitempty"`
	ViolationState      string           `json:"violation_state,omitempty"`
	CounterexampleTrace []string         `json:"counterexample_trace,omitempty"`
	OracleCanSayNo      bool             `json:"oracle_can_say_no,omitempty"`
	ValidationVerdict   string           `json:"validation_verdict,omitempty"`
	ValidatorRole       string           `json:"validator_role,omitempty"`
	AdmitsVerification  bool             `json:"admits_verification"`
	Gate0Ready          bool             `json:"gate0_ready"`
	EvidenceRefs        []string         `json:"evidence_refs,omitempty"`
	RequiredNextAction  string           `json:"required_next_action,omitempty"`
	Provenance          ReviewProvenance `json:"provenance,omitempty"`
}

func projectPrimitiveGraph(events []HuntEvent) (any, error) {
	leads := make(map[string]*primitiveGraphLead)
	hypothesisLead := make(map[string]string)
	artifactLead := make(map[string]string)

	ensureLead := func(leadID string) *primitiveGraphLead {
		leadID = strings.TrimSpace(leadID)
		if leadID == "" {
			leadID = "unknown"
		}
		if l := leads[leadID]; l != nil {
			return l
		}
		l := &primitiveGraphLead{LeadID: leadID}
		leads[leadID] = l
		return l
	}
	touch := func(l *primitiveGraphLead, ev HuntEvent, prov ReviewProvenance) {
		if ev.Seq > l.LastSeq {
			l.LastSeq = ev.Seq
		}
		if l.Provenance == (ReviewProvenance{}) && prov != (ReviewProvenance{}) {
			l.Provenance = prov
		}
		if provenanceNeedsReplay(prov) {
			l.NeedsProvenanceReplay = true
		}
	}

	for _, ev := range events {
		switch ev.Type {
		case string(ThreatModelRecorded):
			var p ThreatModelPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse threat_model/recorded payload: %w", err)
			}
			l := ensureLead(p.LeadID)
			l.Surface = firstNonEmpty(l.Surface, p.Surface)
			l.Boundary = firstNonEmpty(l.Boundary, p.Boundary)
			l.Victim = firstNonEmpty(l.Victim, p.Victim)
			l.AttackerInput = firstNonEmpty(l.AttackerInput, p.AttackerInput)
			touch(l, ev, p.Provenance)
		case string(EntryPointDiscovered):
			var p EntryPointPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse entrypoint/discovered payload: %w", err)
			}
			l := ensureLead(p.LeadID)
			l.Surface = firstNonEmpty(l.Surface, p.Surface)
			l.Boundary = firstNonEmpty(l.Boundary, p.Boundary)
			l.Victim = firstNonEmpty(l.Victim, p.Victim)
			l.AttackerInput = firstNonEmpty(l.AttackerInput, p.AttackerInput)
			upsertPrimitiveEntryPoint(l, primitiveEntryPoint{
				EntryPointID: p.EntryPointID,
				Type:         p.Type,
				Binary:       p.Binary,
				Function:     p.Function,
				Selector:     p.Selector,
				Listener:     p.Listener,
			})
			touch(l, ev, p.Provenance)
		case string(ContextEnriched):
			var p ContextEnrichmentPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse context/enriched payload: %w", err)
			}
			l := ensureLead(p.LeadID)
			l.Boundary = firstNonEmpty(l.Boundary, p.PrivilegeBoundary)
			l.DisasmAnchors = appendUniqueDisasmAnchors(l.DisasmAnchors, p.DisasmAnchors...)
			l.Skills = appendUniqueStrings(l.Skills, p.Skills...)
			l.KnownFPRefs = appendUniqueStrings(l.KnownFPRefs, p.KnownFalsePositiveRefs...)
			l.PriorArtRefs = appendUniqueStrings(l.PriorArtRefs, p.PriorArtRefs...)
			l.KnownDuplicateRefs = appendUniqueStrings(l.KnownDuplicateRefs, p.KnownDuplicateRefs...)
			l.AdjacentVariantTargets = appendUniqueStrings(l.AdjacentVariantTargets, p.AdjacentVariantTargets...)
			touch(l, ev, p.Provenance)
		case string(HypothesisGenerated):
			var p HypothesisPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse hypothesis/generated payload: %w", err)
			}
			l := ensureLead(p.LeadID)
			hypothesisLead[p.HypothesisID] = l.LeadID
			l.Boundary = firstNonEmpty(l.Boundary, p.Boundary)
			l.Victim = firstNonEmpty(l.Victim, p.Victim)
			upsertPrimitiveHypothesis(l, primitiveHypothesis{
				HypothesisID:        p.HypothesisID,
				EntryPointID:        p.EntryPointID,
				BugClass:            p.BugClass,
				PrimitiveClass:      p.PrimitiveClass,
				TrustedFields:       p.TrustedFields,
				Sink:                p.Sink,
				CheapFilter:         p.CheapFilter,
				Oracle:              p.Oracle,
				ExpectedArtifact:    p.ExpectedArtifact,
				Invariant:           p.Invariant,
				ViolationState:      p.ViolationState,
				CounterexampleTrace: p.CounterexampleTrace,
				OracleCanSayNo:      p.OracleCanSayNo,
				Provenance:          p.Provenance,
			})
			touch(l, ev, p.Provenance)
		case string(HypothesisValidated):
			var p HypothesisValidationPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse hypothesis/validated payload: %w", err)
			}
			leadID := hypothesisLead[p.HypothesisID]
			l := ensureLead(leadID)
			updatePrimitiveHypothesisValidation(l, p)
			if p.AdmitsVerification {
				l.AdmitsVerification = true
			}
			if p.Gate0Ready {
				l.Gate0Ready = true
			}
			touch(l, ev, p.Provenance)
		case string(ArtifactRecorded):
			var p ArtifactPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse artifact/recorded payload: %w", err)
			}
			leadID := artifactLead[p.ArtifactID]
			if leadID == "" && p.RunID != "" {
				leadID = p.RunID
			}
			l := ensureLead(leadID)
			l.Artifacts = append(l.Artifacts, p)
			artifactLead[p.ArtifactID] = l.LeadID
			if ev.Seq > l.LastSeq {
				l.LastSeq = ev.Seq
			}
		case string(VerdictRecorded):
			var p VerdictPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse verdict/recorded payload: %w", err)
			}
			leadID := firstNonEmpty(p.CueID, artifactLead[p.ArtifactID], p.Token)
			l := ensureLead(leadID)
			l.Surface = firstNonEmpty(l.Surface, p.Surface)
			cp := p
			l.Verdict = &cp
			if ev.Seq > l.LastSeq {
				l.LastSeq = ev.Seq
			}
		}
	}

	doc := primitiveGraphDoc{projectionHeader: nowHeader()}
	for _, l := range leads {
		if !l.Gate0Ready && len(l.Hypotheses) > 0 {
			l.NeedsRuntimeArtifact = true
		}
		sortPrimitiveLead(l)
		doc.Leads = append(doc.Leads, *l)
	}
	sort.Slice(doc.Leads, func(i, j int) bool {
		if doc.Leads[i].LastSeq == doc.Leads[j].LastSeq {
			return doc.Leads[i].LeadID < doc.Leads[j].LeadID
		}
		return doc.Leads[i].LastSeq < doc.Leads[j].LastSeq
	})
	return doc, nil
}

type providerCallsDoc struct {
	projectionHeader
	LastSeq        int64                          `json:"last_seq"`
	Calls          []ProviderCallPayload          `json:"calls"`
	ByProvider     map[string]providerCallSummary `json:"by_provider"`
	RecentFailures []ProviderCallPayload          `json:"recent_failures,omitempty"`
}

type providerCallSummary struct {
	Started         int64  `json:"started"`
	Completed       int64  `json:"completed"`
	PromptTokensEst int64  `json:"prompt_tokens_est"`
	ProviderNoWork  int64  `json:"provider_no_work"`
	Failures        int64  `json:"failures"`
	LastStatus      string `json:"last_status,omitempty"`
	LastSeq         int64  `json:"last_seq"`
}

func projectProviderCalls(events []HuntEvent) (any, error) {
	doc := providerCallsDoc{
		projectionHeader: nowHeader(),
		ByProvider:       map[string]providerCallSummary{},
	}
	attemptTokens := map[string]int64{}
	attemptProviders := map[string]string{}
	for _, ev := range events {
		et := EventType(ev.Type)
		if et != ProviderCallStarted && et != ProviderCallCompleted {
			continue
		}
		var p ProviderCallPayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return nil, fmt.Errorf("parse %s payload: %w", ev.Type, err)
		}
		if p.Status == "" {
			if et == ProviderCallStarted {
				p.Status = "started"
			} else {
				p.Status = "completed"
			}
		}
		provider := strings.TrimSpace(p.Provider)
		if provider == "" {
			provider = "unknown"
		}
		s := doc.ByProvider[provider]
		if et == ProviderCallStarted {
			s.Started++
		} else {
			s.Completed++
		}
		attemptKey := providerCallProjectionKey(p)
		attemptProviders[attemptKey] = provider
		if et == ProviderCallStarted {
			if _, ok := attemptTokens[attemptKey]; !ok || p.PromptTokensEst > 0 {
				attemptTokens[attemptKey] = int64(p.PromptTokensEst)
			}
		} else if p.PromptTokensEst > 0 || attemptTokens[attemptKey] == 0 {
			attemptTokens[attemptKey] = int64(p.PromptTokensEst)
		}
		if p.ProviderNoWork {
			s.ProviderNoWork++
		}
		if p.FailureClass != "" && p.FailureClass != "none" {
			s.Failures++
			doc.RecentFailures = append(doc.RecentFailures, p)
		}
		s.LastStatus = p.Status
		s.LastSeq = ev.Seq
		doc.ByProvider[provider] = s
		if ev.Seq > doc.LastSeq {
			doc.LastSeq = ev.Seq
		}
		doc.Calls = append(doc.Calls, p)
	}
	for attemptKey, tokens := range attemptTokens {
		provider := attemptProviders[attemptKey]
		if provider == "" {
			provider = "unknown"
		}
		s := doc.ByProvider[provider]
		s.PromptTokensEst += tokens
		doc.ByProvider[provider] = s
	}
	const maxCalls = 200
	if len(doc.Calls) > maxCalls {
		doc.Calls = append([]ProviderCallPayload(nil), doc.Calls[len(doc.Calls)-maxCalls:]...)
	}
	const maxFailures = 50
	if len(doc.RecentFailures) > maxFailures {
		doc.RecentFailures = append([]ProviderCallPayload(nil), doc.RecentFailures[len(doc.RecentFailures)-maxFailures:]...)
	}
	return doc, nil
}

func providerCallProjectionKey(p ProviderCallPayload) string {
	return strings.Join([]string{
		strings.TrimSpace(p.RunID),
		fmt.Sprintf("%d", p.Cycle),
		strings.TrimSpace(p.Worker),
		strings.TrimSpace(p.Role),
		strings.TrimSpace(p.Provider),
		strings.TrimSpace(p.Model),
		strings.TrimSpace(p.LeadKey),
		fmt.Sprintf("%d", p.StartedUnix),
	}, "\x00")
}

type modelBenchRunsDoc struct {
	Schema string `json:"schema"`
	projectionHeader
	LastSeq        int64                    `json:"last_seq"`
	Runs           []ModelOutcomePayload    `json:"runs"`
	ByCombo        []modelBenchComboSummary `json:"by_combo"`
	ReviewRequired []modelBenchComboSummary `json:"review_required,omitempty"`
}

type modelBenchComboSummary struct {
	Combo                  string  `json:"combo"`
	Backend                string  `json:"backend,omitempty"`
	Model                  string  `json:"model,omitempty"`
	TaskClass              string  `json:"task_class,omitempty"`
	Attempts               int64   `json:"attempts"`
	Pass                   int64   `json:"pass"`
	Fail                   int64   `json:"fail"`
	Cases                  int64   `json:"cases,omitempty"`
	PassAt1                float64 `json:"pass_at_1,omitempty"`
	PassAt3                float64 `json:"pass_at_3,omitempty"`
	CandidateFindings      int64   `json:"candidate_findings,omitempty"`
	AcceptedFindings       int64   `json:"accepted_findings,omitempty"`
	VerifiedArtifacts      int64   `json:"verified_artifacts,omitempty"`
	PrecisionAfterChecker  float64 `json:"precision_after_checker,omitempty"`
	FalseNegatives         int64   `json:"false_negatives,omitempty"`
	Overclaims             int64   `json:"overclaims,omitempty"`
	PrerequisiteOverclaims int64   `json:"prerequisite_overclaims,omitempty"`
	ImpactOverclaims       int64   `json:"impact_overclaims,omitempty"`
	CostUSDEst             float64 `json:"cost_usd_est,omitempty"`
	PromptTokensEst        int64   `json:"prompt_tokens_est,omitempty"`
	CompletionTokensEst    int64   `json:"completion_tokens_est,omitempty"`
	CacheReadTokens        int64   `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens       int64   `json:"cache_write_tokens,omitempty"`
	CacheHitRate           float64 `json:"cache_hit_rate,omitempty"`
	Turns                  int64   `json:"turns,omitempty"`
	EmptyTraceTurns        int64   `json:"empty_trace_turns,omitempty"`
	TotalToolCalls         int64   `json:"total_tool_calls,omitempty"`
	RepeatedToolCalls      int64   `json:"repeated_tool_calls,omitempty"`
	DuplicateToolCallRate  float64 `json:"duplicate_tool_call_rate,omitempty"`
	ProviderNoWork         int64   `json:"provider_no_work,omitempty"`
	Killed                 int64   `json:"killed,omitempty"`
	LastSeq                int64   `json:"last_seq"`
}

type modelBenchComboAccumulator struct {
	modelBenchComboSummary
	caseRuns map[string][]ModelOutcomePayload
}

func projectModelBenchRuns(events []HuntEvent) (any, error) {
	doc := modelBenchRunsDoc{
		Schema:           "appleworm.model_bench_runs/v1",
		projectionHeader: nowHeader(),
	}
	groups := map[string]*modelBenchComboAccumulator{}
	for _, ev := range events {
		if EventType(ev.Type) != ModelOutcomeRecorded {
			continue
		}
		var p ModelOutcomePayload
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return nil, fmt.Errorf("parse model_outcome/recorded payload: %w", err)
		}
		normalizeModelOutcomePayload(&p)
		doc.Runs = append(doc.Runs, p)
		if ev.Seq > doc.LastSeq {
			doc.LastSeq = ev.Seq
		}
		key := modelBenchComboKey(p)
		g := groups[key]
		if g == nil {
			g = &modelBenchComboAccumulator{caseRuns: map[string][]ModelOutcomePayload{}}
			g.Combo = firstNonEmpty(p.Combo, modelBenchDefaultCombo(p))
			g.Backend = firstNonEmpty(p.Backend, p.Provider)
			g.Model = p.Model
			g.TaskClass = p.TaskClass
			groups[key] = g
		}
		addModelBenchRun(g, p, ev.Seq)
	}
	for _, g := range groups {
		finalizeModelBenchCombo(g)
		doc.ByCombo = append(doc.ByCombo, g.modelBenchComboSummary)
		if modelBenchReviewRequired(g.modelBenchComboSummary) {
			doc.ReviewRequired = append(doc.ReviewRequired, g.modelBenchComboSummary)
		}
	}
	sort.Slice(doc.ByCombo, func(i, j int) bool {
		a, b := doc.ByCombo[i], doc.ByCombo[j]
		if a.FalseNegatives != b.FalseNegatives {
			return a.FalseNegatives > b.FalseNegatives
		}
		if a.Overclaims != b.Overclaims {
			return a.Overclaims > b.Overclaims
		}
		if a.PassAt3 != b.PassAt3 {
			return a.PassAt3 > b.PassAt3
		}
		if a.Attempts != b.Attempts {
			return a.Attempts > b.Attempts
		}
		return a.Combo < b.Combo
	})
	sort.Slice(doc.ReviewRequired, func(i, j int) bool {
		a, b := doc.ReviewRequired[i], doc.ReviewRequired[j]
		if a.FalseNegatives != b.FalseNegatives {
			return a.FalseNegatives > b.FalseNegatives
		}
		if a.Overclaims != b.Overclaims {
			return a.Overclaims > b.Overclaims
		}
		return a.Combo < b.Combo
	})
	const maxRuns = 500
	if len(doc.Runs) > maxRuns {
		doc.Runs = append([]ModelOutcomePayload(nil), doc.Runs[len(doc.Runs)-maxRuns:]...)
	}
	return doc, nil
}

func normalizeModelOutcomePayload(p *ModelOutcomePayload) {
	if p == nil {
		return
	}
	p.Backend = firstNonEmpty(p.Backend, p.Provider)
	if p.Provider == "" {
		p.Provider = p.Backend
	}
	p.TaskClass = firstNonEmpty(p.TaskClass, p.PromptMode, p.QueueKind, "unknown")
	p.Combo = firstNonEmpty(p.Combo, modelBenchDefaultCombo(*p))
	if p.PrecisionAfterChecker == 0 && p.CandidateFindings > 0 {
		p.PrecisionAfterChecker = rateFloat(float64(p.AcceptedFindings+p.VerifiedArtifacts), float64(p.CandidateFindings))
	}
	if p.DuplicateToolCallRate == 0 && p.TotalToolCalls > 0 {
		p.DuplicateToolCallRate = rateFloat(float64(p.RepeatedToolCalls), float64(p.TotalToolCalls))
	}
}

func modelBenchDefaultCombo(p ModelOutcomePayload) string {
	return strings.Join([]string{
		firstNonEmpty(p.Backend, p.Provider, "unknown"),
		firstNonEmpty(p.Model, "unknown-model"),
		firstNonEmpty(p.TaskClass, p.PromptMode, p.QueueKind, "unknown-task"),
	}, "+")
}

func modelBenchComboKey(p ModelOutcomePayload) string {
	return strings.Join([]string{
		firstNonEmpty(p.Backend, p.Provider, "unknown"),
		firstNonEmpty(p.Model, "unknown-model"),
		firstNonEmpty(p.TaskClass, p.PromptMode, p.QueueKind, "unknown-task"),
		firstNonEmpty(p.Combo, modelBenchDefaultCombo(p)),
	}, "\x00")
}

func addModelBenchRun(g *modelBenchComboAccumulator, p ModelOutcomePayload, seq int64) {
	g.Attempts++
	if modelOutcomePass(p) {
		g.Pass++
	} else {
		g.Fail++
	}
	if p.FalseNegative {
		g.FalseNegatives++
	}
	if p.PrerequisiteOverclaim {
		g.PrerequisiteOverclaims++
		g.Overclaims++
	}
	if p.ImpactOverclaim {
		g.ImpactOverclaims++
		g.Overclaims++
	}
	g.CandidateFindings += int64(p.CandidateFindings)
	g.AcceptedFindings += int64(p.AcceptedFindings)
	g.VerifiedArtifacts += int64(p.VerifiedArtifacts)
	g.CostUSDEst += p.CostUSDEst
	g.PromptTokensEst += int64(p.PromptTokensEst)
	g.CompletionTokensEst += int64(p.CompletionTokensEst)
	g.CacheReadTokens += int64(p.CacheReadTokens)
	g.CacheWriteTokens += int64(p.CacheWriteTokens)
	g.Turns += int64(p.Turns)
	g.EmptyTraceTurns += int64(p.EmptyTraceTurns)
	g.TotalToolCalls += int64(p.TotalToolCalls)
	g.RepeatedToolCalls += int64(p.RepeatedToolCalls)
	if p.ProviderNoWork {
		g.ProviderNoWork++
	}
	if p.Killed {
		g.Killed++
	}
	if seq > g.LastSeq {
		g.LastSeq = seq
	}
	caseID := strings.TrimSpace(firstNonEmpty(p.CaseID, p.LeadKey, fmt.Sprintf("run:%s:%d", p.RunID, p.Cycle)))
	if caseID != "" {
		g.caseRuns[caseID] = append(g.caseRuns[caseID], p)
	}
}

func finalizeModelBenchCombo(g *modelBenchComboAccumulator) {
	g.Cases = int64(len(g.caseRuns))
	if g.CandidateFindings > 0 {
		g.PrecisionAfterChecker = rateFloat(float64(g.AcceptedFindings+g.VerifiedArtifacts), float64(g.CandidateFindings))
	}
	cacheDenom := g.CacheReadTokens + g.CacheWriteTokens
	if cacheDenom > 0 {
		g.CacheHitRate = rateFloat(float64(g.CacheReadTokens), float64(cacheDenom))
	}
	if g.TotalToolCalls > 0 {
		g.DuplicateToolCallRate = rateFloat(float64(g.RepeatedToolCalls), float64(g.TotalToolCalls))
	}
	if len(g.caseRuns) == 0 {
		return
	}
	var passAt1, passAt3 int64
	for _, runs := range g.caseRuns {
		sort.SliceStable(runs, func(i, j int) bool {
			ri, rj := runs[i].RunIndex, runs[j].RunIndex
			if ri == 0 && rj != 0 {
				return false
			}
			if ri != 0 && rj == 0 {
				return true
			}
			if ri != rj {
				return ri < rj
			}
			return runs[i].StartedUnix < runs[j].StartedUnix
		})
		if len(runs) > 0 && modelOutcomePass(runs[0]) {
			passAt1++
		}
		limit := len(runs)
		if limit > 3 {
			limit = 3
		}
		for _, r := range runs[:limit] {
			if modelOutcomePass(r) {
				passAt3++
				break
			}
		}
	}
	g.PassAt1 = rateFloat(float64(passAt1), float64(len(g.caseRuns)))
	g.PassAt3 = rateFloat(float64(passAt3), float64(len(g.caseRuns)))
}

func modelOutcomePass(p ModelOutcomePayload) bool {
	if p.Correct || p.RecallHit || p.Gate0Ready || p.TargetFlagReady || p.VerifiedArtifacts > 0 || p.AcceptedFindings > 0 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(p.Outcome)) {
	case "pass", "passed", "ok", "correct", "accepted", "verified", "progress", "runnable", "artifact", "gate0-ready", "flag-captured":
		return true
	default:
		return false
	}
}

func modelBenchReviewRequired(g modelBenchComboSummary) bool {
	if g.FalseNegatives > 0 || g.Overclaims > 0 || g.ProviderNoWork > 0 || g.Killed > 0 {
		return true
	}
	if g.Attempts >= 3 && g.PassAt3 < 0.34 {
		return true
	}
	if g.TotalToolCalls >= 10 && g.DuplicateToolCallRate >= 0.2 {
		return true
	}
	return false
}

func rateFloat(n, d float64) float64 {
	if d <= 0 {
		return 0
	}
	return float64(int((n/d)*1000+0.5)) / 1000
}

type agentTasksDoc struct {
	Schema string `json:"schema"`
	projectionHeader
	LastSeq          int64                `json:"last_seq"`
	Tasks            []agentTaskSummary   `json:"tasks"`
	OpenTasks        int                  `json:"open_tasks"`
	CompletedTasks   int                  `json:"completed_tasks"`
	ClaimedArtifacts int                  `json:"claimed_artifacts"`
	Violations       []agentTaskViolation `json:"violations,omitempty"`
}

type agentTaskSummary struct {
	TaskID           string                      `json:"task_id"`
	AgentID          string                      `json:"agent_id,omitempty"`
	ParentTaskID     string                      `json:"parent_task_id,omitempty"`
	LeadKey          string                      `json:"lead_key,omitempty"`
	Role             string                      `json:"role,omitempty"`
	Owner            string                      `json:"owner,omitempty"`
	Status           string                      `json:"status,omitempty"`
	WritablePaths    []string                    `json:"writable_paths,omitempty"`
	ExpectedArtifact string                      `json:"expected_artifact,omitempty"`
	StopRule         string                      `json:"stop_rule,omitempty"`
	ProgressMarker   string                      `json:"progress_marker,omitempty"`
	StartedSeq       int64                       `json:"started_seq,omitempty"`
	CompletedSeq     int64                       `json:"completed_seq,omitempty"`
	Artifacts        []AgentArtifactClaimPayload `json:"artifacts,omitempty"`
	Violations       []string                    `json:"violations,omitempty"`
}

type agentTaskViolation struct {
	TaskID string `json:"task_id,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
	Seq    int64  `json:"seq,omitempty"`
}

func projectAgentTasks(events []HuntEvent) (any, error) {
	doc := agentTasksDoc{
		Schema:           "appleworm.agent_tasks/v1",
		projectionHeader: nowHeader(),
	}
	tasks := map[string]*agentTaskSummary{}
	ensureTask := func(taskID string) *agentTaskSummary {
		taskID = strings.TrimSpace(taskID)
		if taskID == "" {
			taskID = "unknown"
		}
		if t := tasks[taskID]; t != nil {
			return t
		}
		t := &agentTaskSummary{TaskID: taskID}
		tasks[taskID] = t
		return t
	}
	addViolation := func(taskID, code, detail string, seq int64) {
		v := agentTaskViolation{TaskID: strings.TrimSpace(taskID), Code: code, Detail: detail, Seq: seq}
		doc.Violations = append(doc.Violations, v)
		t := ensureTask(taskID)
		t.Violations = appendUniqueStrings(t.Violations, code)
	}
	for _, ev := range events {
		if ev.Seq > doc.LastSeq {
			doc.LastSeq = ev.Seq
		}
		switch EventType(ev.Type) {
		case AgentTaskStartedV2:
			var p AgentTaskLifecyclePayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent_task/started payload: %w", err)
			}
			t := ensureTask(p.TaskID)
			t.AgentID = firstNonEmpty(t.AgentID, p.AgentID)
			t.ParentTaskID = firstNonEmpty(t.ParentTaskID, p.ParentTaskID)
			t.LeadKey = firstNonEmpty(t.LeadKey, p.LeadKey)
			t.Role = firstNonEmpty(t.Role, p.Role)
			t.Owner = firstNonEmpty(t.Owner, p.Owner)
			t.Status = firstNonEmpty(p.Status, "started")
			t.WritablePaths = appendUniqueStrings(t.WritablePaths, p.WritablePaths...)
			t.ExpectedArtifact = firstNonEmpty(t.ExpectedArtifact, p.ExpectedArtifact)
			t.StopRule = firstNonEmpty(t.StopRule, p.StopRule)
			t.ProgressMarker = firstNonEmpty(t.ProgressMarker, p.ProgressMarker)
			t.StartedSeq = ev.Seq
		case AgentTaskCompletedV2:
			var p AgentTaskLifecyclePayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent_task/completed payload: %w", err)
			}
			t := ensureTask(p.TaskID)
			if t.StartedSeq == 0 {
				addViolation(p.TaskID, "completed-without-start", "task completed without an agent_task/started ownership contract", ev.Seq)
			}
			t.AgentID = firstNonEmpty(t.AgentID, p.AgentID)
			t.LeadKey = firstNonEmpty(t.LeadKey, p.LeadKey)
			t.Status = firstNonEmpty(p.Status, "completed")
			t.ExpectedArtifact = firstNonEmpty(t.ExpectedArtifact, p.ExpectedArtifact)
			t.StopRule = firstNonEmpty(t.StopRule, p.StopRule)
			t.ProgressMarker = firstNonEmpty(t.ProgressMarker, p.ProgressMarker)
			t.CompletedSeq = ev.Seq
		case AgentArtifactClaimed:
			var p AgentArtifactClaimPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent_artifact/claimed payload: %w", err)
			}
			t := ensureTask(p.TaskID)
			if t.StartedSeq == 0 {
				addViolation(p.TaskID, "artifact-without-start", "artifact claimed before an ownership contract", ev.Seq)
			}
			if !agentTaskPathAllowed(p.Path, t.WritablePaths) {
				addViolation(p.TaskID, "artifact-outside-writable-path", p.Path, ev.Seq)
			}
			t.AgentID = firstNonEmpty(t.AgentID, p.AgentID)
			t.LeadKey = firstNonEmpty(t.LeadKey, p.LeadKey)
			t.Artifacts = append(t.Artifacts, p)
			doc.ClaimedArtifacts++
		}
	}
	for _, t := range tasks {
		if t.CompletedSeq > 0 {
			doc.CompletedTasks++
			if strings.TrimSpace(t.ExpectedArtifact) != "" && len(t.Artifacts) == 0 {
				addViolation(t.TaskID, "completed-without-claimed-artifact", t.ExpectedArtifact, t.CompletedSeq)
			}
		} else if t.StartedSeq > 0 {
			doc.OpenTasks++
		}
		sort.Strings(t.WritablePaths)
		sort.Strings(t.Violations)
		sort.Slice(t.Artifacts, func(i, j int) bool { return t.Artifacts[i].ArtifactID < t.Artifacts[j].ArtifactID })
		doc.Tasks = append(doc.Tasks, *t)
	}
	sort.Slice(doc.Tasks, func(i, j int) bool { return doc.Tasks[i].TaskID < doc.Tasks[j].TaskID })
	sort.Slice(doc.Violations, func(i, j int) bool {
		if doc.Violations[i].Seq == doc.Violations[j].Seq {
			return doc.Violations[i].Code < doc.Violations[j].Code
		}
		return doc.Violations[i].Seq < doc.Violations[j].Seq
	})
	return doc, nil
}

func agentTaskPathAllowed(path string, writablePaths []string) bool {
	path = strings.TrimSpace(path)
	if path == "" || len(writablePaths) == 0 {
		return false
	}
	cleanPath := filepath.Clean(path)
	for _, allowed := range writablePaths {
		allowed = strings.TrimSpace(allowed)
		if allowed == "" {
			continue
		}
		cleanAllowed := filepath.Clean(allowed)
		if cleanPath == cleanAllowed || strings.HasPrefix(cleanPath, cleanAllowed+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

type agentStatusDoc struct {
	Schema string `json:"schema"`
	projectionHeader
	LastSeq          int64                        `json:"last_seq"`
	Agents           map[string]agentSummary      `json:"agents"`
	Domains          agentStatusDomains           `json:"domains"`
	Sources          map[string]agentStatusSource `json:"sources"`
	Platforms        agentStatusPlatforms         `json:"platforms"`
	UI               agentStatusUI                `json:"ui"`
	ProjectionErrors []string                     `json:"projection_errors"`
}

type agentSummary struct {
	TasksCompleted int64  `json:"tasks_completed"`
	TasksFailed    int64  `json:"tasks_failed"`
	NoChange       int64  `json:"nochange"`
	LastTaskID     string `json:"last_task_id,omitempty"`
	LastStatus     string `json:"last_status,omitempty"`
	LastSeq        int64  `json:"last_seq"`
}

type agentStatusDomains struct {
	CVEs         agentCVEDomain        `json:"cves"`
	Capabilities agentCapabilityDomain `json:"capabilities"`
	Scheduler    agentSchedulerDomain  `json:"scheduler"`
	Packages     agentParityDomain     `json:"packages"`
	Escalation   agentParityDomain     `json:"escalation"`
	Resources    agentParityDomain     `json:"resources"`
	Providers    agentParityDomain     `json:"providers"`
	Coverage     agentParityDomain     `json:"coverage"`
	Audits       agentParityDomain     `json:"audits"`
}

type agentCVEDomain struct {
	Proposals              int64    `json:"proposals"`
	BacktestsTotal         int64    `json:"backtests_total"`
	BacktestsPassed        int64    `json:"backtests_passed"`
	BacktestsFailed        int64    `json:"backtests_failed"`
	RediscoveredCVEs       []string `json:"rediscovered_cves,omitempty"`
	MissedCVEs             []string `json:"missed_cves,omitempty"`
	NeedsMissReview        []string `json:"needs_miss_review,omitempty"`
	RequiredSignalsMissing []string `json:"required_signals_missing,omitempty"`
}

type agentCapabilityDomain struct {
	OpenDemands int64                       `json:"open_demands"`
	Demands     []agentCapabilityStatusItem `json:"demands,omitempty"`
}

type agentCapabilityStatusItem struct {
	DemandID    string `json:"demand_id"`
	Capability  string `json:"capability"`
	NeededFor   string `json:"needed_for"`
	LeadKey     string `json:"lead_key,omitempty"`
	CVEID       string `json:"cve_id,omitempty"`
	TargetBuild string `json:"target_build,omitempty"`
	Blocking    bool   `json:"blocking"`
	Reason      string `json:"reason,omitempty"`
	LastSeq     int64  `json:"last_seq"`
}

type agentSchedulerDomain struct {
	Decisions map[string]int64 `json:"decisions"`
	LastSeq   int64            `json:"last_seq"`
}

type agentParityDomain struct {
	Present          bool             `json:"present"`
	Source           string           `json:"source"`
	SourceKind       string           `json:"source_kind,omitempty"`
	SourceSHA256     string           `json:"source_sha256,omitempty"`
	Command          string           `json:"command,omitempty"`
	ExitCode         int              `json:"exit_code,omitempty"`
	Counters         map[string]int64 `json:"counters,omitempty"`
	ProgressMarker   string           `json:"progress_marker,omitempty"`
	TraceCommand     string           `json:"trace_command,omitempty"`
	ExpectedArtifact string           `json:"expected_artifact,omitempty"`
	MissingReason    string           `json:"missing_reason,omitempty"`
	LastSeq          int64            `json:"last_seq"`
}

type agentStatusSource struct {
	Kind       string `json:"kind"`
	Path       string `json:"path,omitempty"`
	Provenance string `json:"provenance"`
}

type agentStatusPlatforms struct {
	MacOS          agentPlatformRow             `json:"macos"`
	IOS            agentPlatformRow             `json:"ios"`
	IPadOS         agentPlatformRow             `json:"ipados"`
	Artifacts      []AgentPlatformArtifact      `json:"artifacts"`
	ExecutionLanes []AgentPlatformExecutionLane `json:"execution_lanes"`
	ProofGaps      []AgentPlatformProofGap      `json:"proof_gaps"`
}

type agentPlatformRow struct {
	Present        bool   `json:"present"`
	State          string `json:"state"`
	Source         string `json:"source"`
	SourceSHA256   string `json:"source_sha256,omitempty"`
	ProgressMarker string `json:"progress_marker,omitempty"`
	MissingReason  string `json:"missing_reason,omitempty"`
	LastSeq        int64  `json:"last_seq,omitempty"`
}

type agentStatusUI struct {
	Readonly         bool     `json:"readonly"`
	Bind             string   `json:"bind"`
	AllowedRoutes    []string `json:"allowed_routes"`
	MutationRoutes   []string `json:"mutation_routes"`
	TraceCommand     string   `json:"trace_command"`
	ProjectionSource string   `json:"projection_source"`
}

func agentStatusMissingParityDomain(owner string) agentParityDomain {
	return agentParityDomain{
		Present:       false,
		Source:        owner,
		MissingReason: "P0.5 parity observer not implemented",
	}
}

func agentStatusDefaultPlatforms() agentStatusPlatforms {
	return agentStatusPlatforms{
		MacOS:  agentPlatformRow{Present: false, State: "missing", Source: "runtime-lane-observer", MissingReason: "P0.6 platform observer not implemented"},
		IOS:    agentPlatformRow{Present: false, State: "missing", Source: "runtime-lane-observer", MissingReason: "P0.6 platform observer not implemented"},
		IPadOS: agentPlatformRow{Present: false, State: "missing", Source: "runtime-lane-observer", MissingReason: "P0.6 platform observer not implemented"},
		Artifacts: []AgentPlatformArtifact{
			{ArtifactID: "artifact:placeholder:platform-static", Kind: "static-artifact", State: "missing", EvidenceRef: "platform-artifact-indexer"},
		},
		ExecutionLanes: []AgentPlatformExecutionLane{
			{LaneID: "lane:placeholder:runtime", Lane: "runtime", State: "missing", EvidenceRef: "runtime-lane-observer"},
		},
		ProofGaps: []AgentPlatformProofGap{
			{Platform: "ios", RequiredLane: "ios-physical", AvailableLane: "ios-simulator", CapabilityKey: "ios-physical-device", State: "missing", Reason: "simulator/static proof cannot satisfy physical-device proof"},
			{Platform: "ipados", RequiredLane: "ipados-physical", AvailableLane: "ios-simulator", CapabilityKey: "ipados-physical-device", State: "missing", Reason: "simulator/static proof cannot satisfy physical-device proof"},
			{Platform: "macos", RequiredLane: "hardware-protocol-rig", AvailableLane: "macos-vm", CapabilityKey: "macos-hardware-rig", State: "missing", Reason: "VM proof cannot satisfy hardware-rig proof"},
		},
	}
}

func agentStatusDefaultUI() agentStatusUI {
	return agentStatusUI{
		Readonly:         true,
		Bind:             "127.0.0.1",
		AllowedRoutes:    []string{"/", "/agent_status.json", "/trace"},
		MutationRoutes:   []string{},
		TraceCommand:     "./bin/appleworm-mem agentd trace",
		ProjectionSource: "data/agent_status.json",
	}
}

func projectAgentStatus(events []HuntEvent) (any, error) {
	doc := agentStatusDoc{
		Schema:           "appleworm.agent_status/v1",
		projectionHeader: nowHeader(),
		Agents:           map[string]agentSummary{},
		Domains: agentStatusDomains{
			Scheduler:  agentSchedulerDomain{Decisions: map[string]int64{}},
			Packages:   agentStatusMissingParityDomain("package-steward"),
			Escalation: agentStatusMissingParityDomain("escalation-driver"),
			Resources:  agentStatusMissingParityDomain("resource-broker"),
			Providers:  agentStatusMissingParityDomain("provider-model-broker"),
			Coverage:   agentStatusMissingParityDomain("coverage-corpus-curator"),
			Audits:     agentStatusMissingParityDomain("crash-artifact-auditor"),
		},
		Sources: map[string]agentStatusSource{
			"event_log": {
				Kind:       "hunt_events",
				Path:       "data/hunt_events.jsonl",
				Provenance: "projection-derived",
			},
			"registry": {
				Kind:       "agentd_registry",
				Path:       "config/agentd-*.yaml",
				Provenance: "registry-rev-required-for-append",
			},
		},
		Platforms:        agentStatusDefaultPlatforms(),
		UI:               agentStatusDefaultUI(),
		ProjectionErrors: []string{},
	}
	demands := map[string]agentCapabilityStatusItem{}
	rediscovered := map[string]bool{}
	missed := map[string]bool{}
	missingSignals := map[string]bool{}
	needsMissReview := map[string]bool{}

	for _, ev := range events {
		if ev.Seq > doc.LastSeq {
			doc.LastSeq = ev.Seq
		}
		switch ev.Type {
		case string(AgentProposal):
			var p AgentProposalPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent/proposal payload: %w", err)
			}
			doc.Domains.CVEs.Proposals++
			if p.CVEID != "" {
				needsMissReview[p.CVEID] = true
			}
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, "proposal", ev.Seq)
		case string(AgentCapabilityDemand):
			var p AgentCapabilityDemandPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse capability/demanded payload: %w", err)
			}
			demands[p.DemandID] = agentCapabilityStatusItem{
				DemandID:    p.DemandID,
				Capability:  p.Capability,
				NeededFor:   p.NeededFor,
				LeadKey:     p.LeadKey,
				CVEID:       p.CVEID,
				TargetBuild: p.TargetBuild,
				Blocking:    p.Blocking,
				Reason:      p.Reason,
				LastSeq:     ev.Seq,
			}
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, "capability-demanded", ev.Seq)
		case string(AgentSchedulerDecision):
			var p AgentSchedulerDecisionPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent/scheduler_decision payload: %w", err)
			}
			doc.Domains.Scheduler.Decisions[p.Decision]++
			if ev.Seq > doc.Domains.Scheduler.LastSeq {
				doc.Domains.Scheduler.LastSeq = ev.Seq
			}
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, p.Decision, ev.Seq)
		case string(AgentDomainObservation):
			var p AgentDomainObservationPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent/domain_observation payload: %w", err)
			}
			updateAgentStatusDomain(&doc.Domains, p, ev.Seq)
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, "domain-observation:"+p.Domain, ev.Seq)
		case string(AgentPlatformObservation):
			var p AgentPlatformObservationPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent/platform_observation payload: %w", err)
			}
			updateAgentStatusPlatforms(&doc.Platforms, p, ev.Seq)
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, "platform-observation:"+p.ObserverKind, ev.Seq)
		case string(AgentTaskCompleted), string(AgentTaskFailed), string(AgentNoChange):
			var p AgentTaskResultPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse %s payload: %w", ev.Type, err)
			}
			s := doc.Agents[p.AgentID]
			switch ev.Type {
			case string(AgentTaskCompleted):
				s.TasksCompleted++
			case string(AgentTaskFailed):
				s.TasksFailed++
			case string(AgentNoChange):
				s.NoChange++
			}
			s.LastTaskID = p.TaskID
			s.LastStatus = p.Status
			s.LastSeq = ev.Seq
			doc.Agents[p.AgentID] = s
		case string(AgentCVEBacktest):
			var p AgentCVEBacktestPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return nil, fmt.Errorf("parse agent/cve_backtest payload: %w", err)
			}
			doc.Domains.CVEs.BacktestsTotal++
			if p.Passed {
				doc.Domains.CVEs.BacktestsPassed++
				rediscovered[p.CVEID] = true
			} else {
				doc.Domains.CVEs.BacktestsFailed++
				missed[p.CVEID] = true
				for _, signal := range missingRequiredSignals(p.RequiredSignals, p.ObservedSignals) {
					missingSignals[p.CVEID+":"+signal] = true
				}
			}
			touchAgentSummary(doc.Agents, p.AgentID, p.TaskID, "cve-backtest", ev.Seq)
		}
	}

	for _, demand := range demands {
		if demand.Blocking {
			doc.Domains.Capabilities.OpenDemands++
		}
		doc.Domains.Capabilities.Demands = append(doc.Domains.Capabilities.Demands, demand)
	}
	sort.Slice(doc.Domains.Capabilities.Demands, func(i, j int) bool {
		return doc.Domains.Capabilities.Demands[i].DemandID < doc.Domains.Capabilities.Demands[j].DemandID
	})
	doc.Domains.CVEs.RediscoveredCVEs = sortedKeys(rediscovered)
	doc.Domains.CVEs.MissedCVEs = sortedKeys(missed)
	doc.Domains.CVEs.NeedsMissReview = sortedKeys(needsMissReview)
	doc.Domains.CVEs.RequiredSignalsMissing = sortedKeys(missingSignals)
	return doc, nil
}

func updateAgentStatusDomain(domains *agentStatusDomains, p AgentDomainObservationPayload, seq int64) {
	target := agentStatusDomainRef(domains, p.Domain)
	if target == nil {
		return
	}
	target.Present = p.Present
	target.Source = p.Source
	target.SourceKind = p.SourceKind
	target.SourceSHA256 = p.SourceSHA256
	target.Command = p.Command
	target.ExitCode = p.ExitCode
	target.Counters = copyInt64Map(p.Counters)
	target.ProgressMarker = p.ProgressMarker
	target.TraceCommand = "./bin/appleworm-mem agentd trace -task " + p.TaskID
	if p.TraceKey != "" {
		target.TraceCommand = "./bin/appleworm-mem agentd trace -lead " + p.TraceKey
	}
	target.ExpectedArtifact = p.ExpectedArtifact
	target.MissingReason = p.MissingReason
	target.LastSeq = seq
}

func updateAgentStatusPlatforms(platforms *agentStatusPlatforms, p AgentPlatformObservationPayload, seq int64) {
	for _, summary := range p.Summaries {
		row := agentPlatformRow{
			Present:        summary.Present,
			State:          summary.State,
			Source:         firstNonEmpty(summary.Source, p.Source),
			SourceSHA256:   p.SourceSHA256,
			ProgressMarker: p.ProgressMarker,
			MissingReason:  summary.MissingReason,
			LastSeq:        seq,
		}
		switch strings.TrimSpace(summary.Platform) {
		case "macos":
			platforms.MacOS = row
		case "ios":
			platforms.IOS = row
		case "ipados":
			platforms.IPadOS = row
		}
	}
	if len(p.Artifacts) > 0 {
		platforms.Artifacts = upsertAgentPlatformArtifacts(platforms.Artifacts, p.Artifacts)
		sort.Slice(platforms.Artifacts, func(i, j int) bool {
			return platforms.Artifacts[i].ArtifactID < platforms.Artifacts[j].ArtifactID
		})
	}
	if len(p.ExecutionLanes) > 0 {
		platforms.ExecutionLanes = upsertAgentPlatformExecutionLanes(platforms.ExecutionLanes, p.ExecutionLanes)
		sort.Slice(platforms.ExecutionLanes, func(i, j int) bool {
			return platforms.ExecutionLanes[i].LaneID < platforms.ExecutionLanes[j].LaneID
		})
	}
	if len(p.ProofGaps) > 0 {
		platforms.ProofGaps = upsertAgentPlatformProofGaps(platforms.ProofGaps, p.ProofGaps)
		sort.Slice(platforms.ProofGaps, func(i, j int) bool {
			if platforms.ProofGaps[i].Platform != platforms.ProofGaps[j].Platform {
				return platforms.ProofGaps[i].Platform < platforms.ProofGaps[j].Platform
			}
			return platforms.ProofGaps[i].CapabilityKey < platforms.ProofGaps[j].CapabilityKey
		})
	}
}

func upsertAgentPlatformArtifacts(dst, src []AgentPlatformArtifact) []AgentPlatformArtifact {
	if len(src) == 0 {
		return dst
	}
	out := make([]AgentPlatformArtifact, 0, len(dst)+len(src))
	index := map[string]int{}
	for _, item := range dst {
		if strings.HasPrefix(item.ArtifactID, "artifact:placeholder:") {
			continue
		}
		index[item.ArtifactID] = len(out)
		out = append(out, item)
	}
	for _, item := range src {
		if pos, ok := index[item.ArtifactID]; ok {
			out[pos] = item
			continue
		}
		index[item.ArtifactID] = len(out)
		out = append(out, item)
	}
	return out
}

func upsertAgentPlatformExecutionLanes(dst, src []AgentPlatformExecutionLane) []AgentPlatformExecutionLane {
	if len(src) == 0 {
		return dst
	}
	out := make([]AgentPlatformExecutionLane, 0, len(dst)+len(src))
	index := map[string]int{}
	for _, item := range dst {
		if strings.HasPrefix(item.LaneID, "lane:placeholder:") {
			continue
		}
		index[item.LaneID] = len(out)
		out = append(out, item)
	}
	for _, item := range src {
		if pos, ok := index[item.LaneID]; ok {
			out[pos] = item
			continue
		}
		index[item.LaneID] = len(out)
		out = append(out, item)
	}
	return out
}

func upsertAgentPlatformProofGaps(dst, src []AgentPlatformProofGap) []AgentPlatformProofGap {
	if len(src) == 0 {
		return dst
	}
	out := append([]AgentPlatformProofGap(nil), dst...)
	index := map[string]int{}
	for i, item := range out {
		index[agentPlatformProofGapKey(item)] = i
	}
	for _, item := range src {
		key := agentPlatformProofGapKey(item)
		if pos, ok := index[key]; ok {
			out[pos] = item
			continue
		}
		index[key] = len(out)
		out = append(out, item)
	}
	return out
}

func agentPlatformProofGapKey(gap AgentPlatformProofGap) string {
	return strings.Join([]string{gap.Platform, gap.RequiredLane, gap.CapabilityKey}, "\x00")
}

func agentStatusDomainRef(domains *agentStatusDomains, domain string) *agentParityDomain {
	switch strings.TrimSpace(domain) {
	case "packages":
		return &domains.Packages
	case "escalation":
		return &domains.Escalation
	case "resources":
		return &domains.Resources
	case "providers":
		return &domains.Providers
	case "coverage":
		return &domains.Coverage
	case "audits":
		return &domains.Audits
	default:
		return nil
	}
}

func copyInt64Map(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func touchAgentSummary(agents map[string]agentSummary, agentID, taskID, status string, seq int64) {
	if strings.TrimSpace(agentID) == "" {
		agentID = "unknown"
	}
	s := agents[agentID]
	s.LastTaskID = taskID
	s.LastStatus = status
	if seq > s.LastSeq {
		s.LastSeq = seq
	}
	agents[agentID] = s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func missingRequiredSignals(required, observed []string) []string {
	seen := map[string]bool{}
	for _, signal := range observed {
		if strings.TrimSpace(signal) != "" {
			seen[signal] = true
		}
	}
	var missing []string
	for _, signal := range required {
		if strings.TrimSpace(signal) != "" && !seen[signal] {
			missing = append(missing, signal)
		}
	}
	sort.Strings(missing)
	return missing
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func provenanceNeedsReplay(p ReviewProvenance) bool {
	if p == (ReviewProvenance{}) {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(p.ProvenanceMode))
	return mode == "" || mode == "stale" || mode == "halt" ||
		strings.TrimSpace(p.SourceRev) == "" ||
		strings.TrimSpace(p.TargetBuild) == ""
}

func upsertPrimitiveEntryPoint(l *primitiveGraphLead, ep primitiveEntryPoint) {
	if strings.TrimSpace(ep.EntryPointID) == "" {
		return
	}
	for i := range l.EntryPoints {
		if l.EntryPoints[i].EntryPointID == ep.EntryPointID {
			l.EntryPoints[i] = ep
			return
		}
	}
	l.EntryPoints = append(l.EntryPoints, ep)
}

func upsertPrimitiveHypothesis(l *primitiveGraphLead, h primitiveHypothesis) {
	if strings.TrimSpace(h.HypothesisID) == "" {
		return
	}
	for i := range l.Hypotheses {
		if l.Hypotheses[i].HypothesisID == h.HypothesisID {
			validationVerdict := l.Hypotheses[i].ValidationVerdict
			validatorRole := l.Hypotheses[i].ValidatorRole
			admit := l.Hypotheses[i].AdmitsVerification
			gate0 := l.Hypotheses[i].Gate0Ready
			evidence := l.Hypotheses[i].EvidenceRefs
			next := l.Hypotheses[i].RequiredNextAction
			l.Hypotheses[i] = h
			l.Hypotheses[i].ValidationVerdict = validationVerdict
			l.Hypotheses[i].ValidatorRole = validatorRole
			l.Hypotheses[i].AdmitsVerification = admit
			l.Hypotheses[i].Gate0Ready = gate0
			l.Hypotheses[i].EvidenceRefs = evidence
			l.Hypotheses[i].RequiredNextAction = next
			return
		}
	}
	l.Hypotheses = append(l.Hypotheses, h)
}

func updatePrimitiveHypothesisValidation(l *primitiveGraphLead, p HypothesisValidationPayload) {
	for i := range l.Hypotheses {
		if l.Hypotheses[i].HypothesisID == p.HypothesisID {
			l.Hypotheses[i].ValidationVerdict = p.Verdict
			l.Hypotheses[i].ValidatorRole = p.ValidatorRole
			l.Hypotheses[i].AdmitsVerification = p.AdmitsVerification
			l.Hypotheses[i].Gate0Ready = p.Gate0Ready
			l.Hypotheses[i].EvidenceRefs = p.EvidenceRefs
			l.Hypotheses[i].RequiredNextAction = p.RequiredNextAction
			return
		}
	}
	l.Hypotheses = append(l.Hypotheses, primitiveHypothesis{
		HypothesisID:       p.HypothesisID,
		ValidationVerdict:  p.Verdict,
		ValidatorRole:      p.ValidatorRole,
		AdmitsVerification: p.AdmitsVerification,
		Gate0Ready:         p.Gate0Ready,
		EvidenceRefs:       p.EvidenceRefs,
		RequiredNextAction: p.RequiredNextAction,
		Provenance:         p.Provenance,
	})
}

func appendUniqueDisasmAnchors(dst []DisasmAnchor, src ...DisasmAnchor) []DisasmAnchor {
	for _, item := range src {
		found := false
		for _, existing := range dst {
			if existing == item {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, item)
		}
	}
	return dst
}

func appendUniqueStrings(dst []string, src ...string) []string {
	seen := make(map[string]bool, len(dst)+len(src))
	for _, item := range dst {
		seen[item] = true
	}
	for _, item := range src {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		dst = append(dst, item)
		seen[item] = true
	}
	return dst
}

func sortPrimitiveLead(l *primitiveGraphLead) {
	sort.Slice(l.EntryPoints, func(i, j int) bool { return l.EntryPoints[i].EntryPointID < l.EntryPoints[j].EntryPointID })
	sort.Slice(l.Hypotheses, func(i, j int) bool { return l.Hypotheses[i].HypothesisID < l.Hypotheses[j].HypothesisID })
	sort.Slice(l.Artifacts, func(i, j int) bool { return l.Artifacts[i].ArtifactID < l.Artifacts[j].ArtifactID })
	sort.Strings(l.Skills)
	sort.Strings(l.KnownFPRefs)
	sort.Strings(l.PriorArtRefs)
	sort.Strings(l.KnownDuplicateRefs)
	sort.Strings(l.AdjacentVariantTargets)
}
