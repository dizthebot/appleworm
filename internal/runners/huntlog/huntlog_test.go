package huntlog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func newTestLog(t *testing.T) (Log, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "hunt_events.jsonl")
	l, err := Open(path)
	require.NoError(t, err)
	return l, path
}

func TestAppendAutoSeq(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		e := HuntEvent{Type: string(CueDiscovered)}
		payload, _ := json.Marshal(CuePayload{CueID: "c" + string(rune('1'+i))})
		e.Payload = payload
		require.NoError(t, l.Append(ctx, e))
	}

	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 3)
	for i, ev := range events {
		require.Equal(t, int64(i+1), ev.Seq)
		require.NotEmpty(t, ev.TS)
		require.NotZero(t, ev.Unix)
	}
}

func TestAppendExplicitSeqMonotonic(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	require.NoError(t, l.Append(ctx, HuntEvent{Seq: 1, Type: string(CueDiscovered)}))
	require.NoError(t, l.Append(ctx, HuntEvent{Seq: 2, Type: string(CueQueued)}))
	require.Error(t, l.Append(ctx, HuntEvent{Seq: 4, Type: string(CueDeferred)}))
	require.Error(t, l.Append(ctx, HuntEvent{Seq: 2, Type: string(CueDead)}))

	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 2)
}

func TestReadSince(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		require.NoError(t, l.Append(ctx, HuntEvent{Type: string(CueDiscovered)}))
	}

	events, err := l.ReadSince(3)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, int64(4), events[0].Seq)
	require.Equal(t, int64(5), events[1].Seq)
}

func TestPayloadRoundTrip(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	payload := PocPayload{
		RunID:    "run-123",
		Verified: true,
		Detail:   "matched",
	}
	b, _ := json.Marshal(payload)
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(PocCompleted), Payload: b}))

	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 1)

	var got PocPayload
	require.NoError(t, json.Unmarshal(events[0].Payload, &got))
	require.Equal(t, payload, got)
}

func TestAgenticReviewLanePayloadRoundTrip(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	prov := ReviewProvenance{
		SourceRoot:     "dyld-cache",
		SourceRev:      "sha256:source",
		TargetBuild:    "25G76",
		InputSHA256:    "sha256:input",
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	events := []HuntEvent{
		{
			Type: string(ThreatModelRecorded),
			Payload: mustJSON(t, ThreatModelPayload{
				LeadID:                "lead-a",
				Surface:               "QuickLook movie thumbnail",
				Boundary:              "file delivered to QuickLook",
				Victim:                "QuickLookThumbnailsAgent",
				AttackerInput:         "movie sample bytes",
				EntryPoints:           []string{"entry-a"},
				ExpectedGate0Artifact: "victim IPS",
				Provenance:            prov,
			}),
		},
		{
			Type: string(EntryPointDiscovered),
			Payload: mustJSON(t, EntryPointPayload{
				LeadID:        "lead-a",
				EntryPointID:  "entry-a",
				Type:          "quicklook-generator",
				Binary:        "VideoToolbox",
				Function:      "DecodeFrame",
				AttackerInput: "movie sample bytes",
				Boundary:      "file delivered to QuickLook",
				Victim:        "QuickLookThumbnailsAgent",
				Provenance:    prov,
			}),
		},
		{
			Type: string(ContextEnriched),
			Payload: mustJSON(t, ContextEnrichmentPayload{
				LeadID:            "lead-a",
				EntryPointID:      "entry-a",
				CallerChain:       []string{"QuickLookThumbnailsAgent", "VideoToolbox", "DecodeFrame"},
				SinkCandidates:    []string{"bounded copy sink"},
				Sanitizers:        []string{"none visible before sink"},
				PrivilegeBoundary: "sandboxed producer to Apple victim",
				DisasmAnchors: []DisasmAnchor{{
					Binary:       "VideoToolbox",
					Function:     "DecodeFrame",
					Offset:       "0x40",
					TrustedField: "sample_count",
					FieldOffset:  "0x14",
					GuardStatus:  "no descriptor cross-check",
				}},
				Skills:        []string{"video-codec"},
				NeedsDataFlow: true,
				Provenance:    prov,
			}),
		},
		{
			Type: string(HypothesisGenerated),
			Payload: mustJSON(t, HypothesisPayload{
				LeadID:           "lead-a",
				EntryPointID:     "entry-a",
				HypothesisID:     "hyp-a",
				BugClass:         "oob-read",
				PrimitiveClass:   "count-vs-length",
				TrustedFields:    []TrustedField{{Name: "sample_count", Offset: "0x14", Width: "u16", Mutation: "raise count only", Feeds: "loop bound"}},
				Sink:             "bounded copy sink",
				Boundary:         "file delivered to QuickLook",
				Victim:           "QuickLookThumbnailsAgent",
				CheapFilter:      "sample still decodes",
				Oracle:           "verify-gate victim IPS parser",
				ExpectedArtifact: "victim IPS",
				RejectIf:         []string{"self-harness procName"},
				Confidence:       4,
				Provenance:       prov,
			}),
		},
		{
			Type: string(HypothesisValidated),
			Payload: mustJSON(t, HypothesisValidationPayload{
				HypothesisID:       "hyp-a",
				ValidatorRole:      "reachability-checker",
				Verdict:            "hold-for-runtime",
				Reason:             "all packets present; Gate-0 still pending",
				EvidenceRefs:       []string{"work/lead-a/context.json"},
				AdmitsVerification: true,
				Gate0Ready:         false,
				Provenance:         prov,
			}),
		},
	}
	for _, ev := range events {
		require.NoError(t, l.Append(ctx, ev))
	}
	got, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, got, len(events))
	require.Equal(t, string(ThreatModelRecorded), got[0].Type)
	require.Equal(t, string(HypothesisValidated), got[len(got)-1].Type)

	var validation HypothesisValidationPayload
	require.NoError(t, json.Unmarshal(got[len(got)-1].Payload, &validation))
	require.True(t, validation.AdmitsVerification)
	require.False(t, validation.Gate0Ready, "agentic packet validation must not become Gate-0 proof")
	require.Equal(t, "25G76", validation.Provenance.TargetBuild)
}

func TestCorruptionRecovery(t *testing.T) {
	l, path := newTestLog(t)
	ctx := context.Background()
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(CueDiscovered)}))
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(CueQueued)}))

	// Append a truncated line.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = f.WriteString(`{"seq":3,"ts":"2026-08-18T00:00:00Z","unix":1,"type":"cue/deferred","payload":{`)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	// Re-open should recover and drop the truncated line.
	l2, err := Open(path)
	require.NoError(t, err)
	events, err := l2.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, int64(2), events[len(events)-1].Seq)

	// Append after recovery should continue the sequence.
	require.NoError(t, l2.Append(ctx, HuntEvent{Type: string(CueDeferred)}))
	events, err = l2.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 3)
	require.Equal(t, int64(3), events[2].Seq)
}

func TestProjectionSelfAuditState(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	state1 := map[string]any{"cycle": 1, "coverage": 5}
	b1, _ := json.Marshal(state1)
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(AuditTick), Payload: b1}))

	state2 := map[string]any{"cycle": 2, "coverage": 7}
	b2, _ := json.Marshal(state2)
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(AuditTick), Payload: b2}))

	dir := t.TempDir()
	target := filepath.Join(dir, "self_audit_state.json")
	require.NoError(t, l.Project("self_audit_state", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(data, &got))
	require.Equal(t, "data/hunt_events.jsonl", got["_projected_from"])
	require.NotEmpty(t, got["_projected_at"])
	require.Equal(t, float64(2), got["cycle"])
	require.Equal(t, float64(7), got["coverage"])
}

func TestProjectionSubmittedSurfaces(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceSubmitted),
		Payload: mustJSON(t, SurfaceSubmittedPayload{Token: "tok-a", Reason: "first"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(VerdictRecorded),
		Payload: mustJSON(t, VerdictPayload{Token: "tok-b", Status: "submitted", Reason: "second"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(VerdictRecorded),
		Payload: mustJSON(t, VerdictPayload{Token: "tok-a", Status: "submitted", Reason: "updated"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(VerdictRecorded),
		Payload: mustJSON(t, VerdictPayload{Token: "tok-c", Status: "hold"}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "submitted_surfaces.json")
	require.NoError(t, l.Project("submitted_surfaces", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got submittedSurfacesDoc
	require.NoError(t, json.Unmarshal(data, &got))
	require.Equal(t, "data/hunt_events.jsonl", got.ProjectedFrom)
	require.Len(t, got.Entries, 2)
	require.Equal(t, "tok-a", got.Entries[0].Token)
	require.Equal(t, "updated", got.Entries[0].Reason)
	require.Equal(t, "tok-b", got.Entries[1].Token)
}

func TestProjectionSubmittedSurfacesBackfillsMissingReason(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceSubmitted),
		Payload: mustJSON(t, SurfaceSubmittedPayload{Token: "legacy-surface-token"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(VerdictRecorded),
		Payload: mustJSON(t, VerdictPayload{Token: "legacy-verdict-token", Status: "submitted"}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "submitted_surfaces.json")
	require.NoError(t, l.Project("submitted_surfaces", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got submittedSurfacesDoc
	require.NoError(t, json.Unmarshal(data, &got))
	require.Len(t, got.Entries, 2)
	require.Equal(t, "legacy surface/submitted event omitted reason; token retained for standing protection", got.Entries[0].Reason)
	require.Equal(t, "legacy submitted verdict omitted reason; token retained for standing protection", got.Entries[1].Reason)
}

func TestProjectionSubmittedSurfacesRetractionRemovesLegacyBlanket(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceSubmitted),
		Payload: mustJSON(t, SurfaceSubmittedPayload{Token: "coresymbolication", Reason: "legacy blanket"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceProtectionRetracted),
		Payload: mustJSON(t, SurfaceProtectionRetractionPayload{Token: "coresymbolication", Reason: "subsumed by precise ticket"}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "submitted_surfaces.json")
	require.NoError(t, l.Project("submitted_surfaces", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got submittedSurfacesDoc
	require.NoError(t, json.Unmarshal(data, &got))
	require.Empty(t, got.Entries)
}

func TestProjectionSubmittedSurfacesPreservesCuratedRowsUnlessRetracted(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceSubmitted),
		Payload: mustJSON(t, SurfaceSubmittedPayload{Token: "event-row", Reason: "from event"}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(SurfaceProtectionRetracted),
		Payload: mustJSON(t, SurfaceProtectionRetractionPayload{Token: "retracted-curated", Reason: "narrowed"}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "submitted_surfaces.json")
	seed := submittedSurfacesDoc{Entries: []submittedSurfaceEntry{
		{Token: "unclamped volumecount", Reason: "hand-curated re-fire gate"},
		{Token: "retracted-curated", Reason: "was curated"},
	}}
	raw, err := json.Marshal(seed)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(target, raw, 0o644))

	require.NoError(t, l.Project("submitted_surfaces", target))
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got submittedSurfacesDoc
	require.NoError(t, json.Unmarshal(data, &got))
	tokens := map[string]string{}
	for _, e := range got.Entries {
		tokens[e.Token] = e.Reason
	}
	require.Contains(t, tokens, "event-row")
	require.Equal(t, "hand-curated re-fire gate", tokens["unclamped volumecount"], "curated row must survive re-projection")
	require.NotContains(t, tokens, "retracted-curated", "retraction event must still remove a curated row")
}

func TestProjectionFocus(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()

	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(FocusRotate),
		Payload: mustJSON(t, FocusRotatePayload{Focus: "memory", Version: 1}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type:    string(FocusRotate),
		Payload: mustJSON(t, FocusRotatePayload{Focus: "target-flag", Version: 2}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "focus.json")
	require.NoError(t, l.Project("focus", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got focusDoc
	require.NoError(t, json.Unmarshal(data, &got))
	require.Equal(t, "data/hunt_events.jsonl", got.ProjectedFrom)
	require.Equal(t, "target-flag", got.Focus)
	require.Equal(t, 2, got.Version)
}

func TestProjectionPrimitiveGraph(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	prov := ReviewProvenance{
		SourceRoot:     "dyld-cache",
		SourceRev:      "sha256:source",
		TargetBuild:    "25G76",
		InputSHA256:    "sha256:input",
		ArtifactSHA256: "PENDING",
		ProvenanceMode: "current",
	}
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(ThreatModelRecorded),
		Payload: mustJSON(t, ThreatModelPayload{
			LeadID:                "lead-a",
			Surface:               "QuickLook movie thumbnail",
			Boundary:              "file delivered to QuickLook",
			Victim:                "QuickLookThumbnailsAgent",
			AttackerInput:         "movie sample bytes",
			ExpectedGate0Artifact: "victim IPS",
			Provenance:            prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(EntryPointDiscovered),
		Payload: mustJSON(t, EntryPointPayload{
			LeadID:       "lead-a",
			EntryPointID: "entry-a",
			Type:         "quicklook-generator",
			Binary:       "VideoToolbox",
			Function:     "DecodeFrame",
			Provenance:   prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(ContextEnriched),
		Payload: mustJSON(t, ContextEnrichmentPayload{
			LeadID:       "lead-a",
			EntryPointID: "entry-a",
			DisasmAnchors: []DisasmAnchor{{
				Binary:       "VideoToolbox",
				Function:     "DecodeFrame",
				Offset:       "0x40",
				TrustedField: "sample_count",
				FieldOffset:  "0x14",
				GuardStatus:  "no descriptor cross-check",
			}},
			PriorArtRefs:           []string{"known-glitch-catalog"},
			KnownDuplicateRefs:     []string{"submitted-sibling"},
			AdjacentVariantTargets: []string{"VideoToolbox:DecodeFrameSibling"},
			Skills:                 []string{"video-codec"},
			Provenance:             prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(HypothesisGenerated),
		Payload: mustJSON(t, HypothesisPayload{
			LeadID:              "lead-a",
			EntryPointID:        "entry-a",
			HypothesisID:        "hyp-a",
			BugClass:            "oob-read",
			PrimitiveClass:      "count-vs-length",
			TrustedFields:       []TrustedField{{Name: "sample_count", Offset: "0x14", Mutation: "raise count only", Feeds: "loop bound"}},
			Sink:                "looped descriptor read",
			CheapFilter:         "sample still decodes",
			Oracle:              "verify-gate victim IPS parser",
			ExpectedArtifact:    "victim IPS",
			Invariant:           "sample_count <= descriptor_count",
			ViolationState:      "sample_count > descriptor_count reaches descriptor read",
			CounterexampleTrace: []string{"entry-a", "DecodeFrame+0x40"},
			OracleCanSayNo:      true,
			Provenance:          prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(HypothesisValidated),
		Payload: mustJSON(t, HypothesisValidationPayload{
			HypothesisID:       "hyp-a",
			ValidatorRole:      "reachability-checker",
			Verdict:            "admit-verification",
			EvidenceRefs:       []string{"work/lead-a/context.json"},
			AdmitsVerification: true,
			Gate0Ready:         false,
			Provenance:         prov,
		}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "primitive_graph.json")
	require.NoError(t, l.Project("primitive_graph", target))

	data, err := os.ReadFile(target)
	require.NoError(t, err)
	var got primitiveGraphDoc
	require.NoError(t, json.Unmarshal(data, &got))
	require.Equal(t, "data/hunt_events.jsonl", got.ProjectedFrom)
	require.Len(t, got.Leads, 1)
	lead := got.Leads[0]
	require.Equal(t, "lead-a", lead.LeadID)
	require.Equal(t, "QuickLookThumbnailsAgent", lead.Victim)
	require.True(t, lead.AdmitsVerification)
	require.False(t, lead.Gate0Ready)
	require.True(t, lead.NeedsRuntimeArtifact)
	require.False(t, lead.NeedsProvenanceReplay)
	require.Len(t, lead.DisasmAnchors, 1)
	require.Equal(t, "sample_count", lead.DisasmAnchors[0].TrustedField)
	require.Equal(t, []string{"known-glitch-catalog"}, lead.PriorArtRefs)
	require.Equal(t, []string{"submitted-sibling"}, lead.KnownDuplicateRefs)
	require.Equal(t, []string{"VideoToolbox:DecodeFrameSibling"}, lead.AdjacentVariantTargets)
	require.Len(t, lead.Hypotheses, 1)
	require.Equal(t, "admit-verification", lead.Hypotheses[0].ValidationVerdict)
	require.Equal(t, "sample_count", lead.Hypotheses[0].TrustedFields[0].Name)
	require.Equal(t, "sample_count <= descriptor_count", lead.Hypotheses[0].Invariant)
	require.True(t, lead.Hypotheses[0].OracleCanSayNo)
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestProjectionReviewManifestTracksPartialAndCompleteTrajectories(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	leadID := "research-intel-agx-current"
	provenance := ReviewProvenance{SourceRoot: "agx-firmware", SourceRev: "sha256:current", TargetBuild: "26A999", ProvenanceMode: "current"}
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(CueQueued),
		Payload: mustJSON(t, CueAdmissionPayload{
			CueID: "agx-current", LeadKey: leadID, PassID: "pass-1", Priority: 95,
			Component: "AGX", Method: "disasm-diff", TargetBuild: "26A999", ExpectedArtifact: "current-build disassembly",
		}),
	}))

	dir := t.TempDir()
	target := filepath.Join(dir, "review_manifest.json")
	require.NoError(t, l.Project("review_manifest", target))
	var partial reviewManifestDoc
	raw, err := os.ReadFile(target)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &partial))
	require.Equal(t, 0, partial.CompleteUnits)
	require.Equal(t, 1, partial.IncompleteUnits)
	require.Len(t, partial.Units, 1)
	require.Contains(t, partial.Units[0].MissingStages, "threat_model/recorded")

	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(ThreatModelRecorded), Payload: mustJSON(t, ThreatModelPayload{LeadID: leadID, Provenance: provenance})}))
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(EntryPointDiscovered), Payload: mustJSON(t, EntryPointPayload{LeadID: leadID, EntryPointID: "entry-1", Provenance: provenance})}))
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(ContextEnriched), Payload: mustJSON(t, ContextEnrichmentPayload{LeadID: leadID, EntryPointID: "entry-1", Provenance: provenance})}))
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(HypothesisGenerated), Payload: mustJSON(t, HypothesisPayload{LeadID: leadID, HypothesisID: "hyp-1", Provenance: provenance})}))
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(HypothesisValidated), Payload: mustJSON(t, HypothesisValidationPayload{
		HypothesisID: "hyp-1", ValidatorRole: "independent-redteam", EvidenceRefs: []string{"work/checker.json"}, Provenance: provenance,
	})}))
	require.NoError(t, l.Project("review_manifest", target))
	var complete reviewManifestDoc
	raw, err = os.ReadFile(target)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &complete))
	require.Equal(t, 1, complete.CompleteUnits)
	require.Equal(t, 0, complete.IncompleteUnits)
	require.True(t, complete.Units[0].Complete)
	require.Empty(t, complete.Units[0].MissingStages)
}

func TestProjectionProviderCallsSummarizesAttempts(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	exitCode := 0
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(ProviderCallStarted),
		Payload: mustJSON(t, ProviderCallPayload{
			RunID: "run-a", Cycle: 7, Worker: "cycle-7", Role: "hunter",
			Provider: "codex", Model: "gpt-test", PromptMode: "yield-escalation",
			PromptScope: "lead=usb", LeadKey: "usb", PromptTokensEst: 1200,
			StartedUnix: 100,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(ProviderCallCompleted),
		Payload: mustJSON(t, ProviderCallPayload{
			RunID: "run-a", Cycle: 7, Worker: "cycle-7", Role: "hunter",
			Provider: "codex", Model: "gpt-test", PromptMode: "yield-escalation",
			PromptScope: "lead=usb", LeadKey: "usb", PromptTokensEst: 1500,
			Status: "ok", FailureClass: "none", AttemptTailSHA256: "sha256:tail",
			StartedUnix: 100, DurationMS: 2000, ExitCode: &exitCode,
		}),
	}))
	target := filepath.Join(t.TempDir(), "provider_calls.json")
	require.NoError(t, l.Project("provider_calls", target))
	var got providerCallsDoc
	raw, err := os.ReadFile(target)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Equal(t, "data/hunt_events.jsonl", got.ProjectedFrom)
	require.Len(t, got.Calls, 2)
	require.Equal(t, int64(1), got.ByProvider["codex"].Started)
	require.Equal(t, int64(1), got.ByProvider["codex"].Completed)
	require.Equal(t, int64(1500), got.ByProvider["codex"].PromptTokensEst)
	require.Equal(t, int64(0), got.ByProvider["codex"].Failures)
}

func TestProjectionAgentTasksFlagsOwnershipViolations(t *testing.T) {
	l, _ := newTestLog(t)
	ctx := context.Background()
	prov := ReviewProvenance{SourceRoot: "repo", SourceRev: "sha256:src", TargetBuild: "26A999", ProvenanceMode: "current"}
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(AgentTaskStartedV2),
		Payload: mustJSON(t, AgentTaskLifecyclePayload{
			TaskID: "task-a", AgentID: "agent-a", LeadKey: "lead-a", Owner: "agent-a",
			WritablePaths: []string{"work/lead-a"}, ExpectedArtifact: "work/lead-a/report.json",
			StopRule: "artifact exists and validates", Provenance: prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(AgentArtifactClaimed),
		Payload: mustJSON(t, AgentArtifactClaimPayload{
			ArtifactID: "artifact-a", TaskID: "task-a", AgentID: "agent-a",
			Path: "work/other/report.json", Kind: "report", SHA256: "sha256:artifact", Provenance: prov,
		}),
	}))
	require.NoError(t, l.Append(ctx, HuntEvent{
		Type: string(AgentTaskCompletedV2),
		Payload: mustJSON(t, AgentTaskLifecyclePayload{
			TaskID: "task-a", AgentID: "agent-a", LeadKey: "lead-a", Status: "completed",
			ExpectedArtifact: "work/lead-a/report.json", Provenance: prov,
		}),
	}))
	target := filepath.Join(t.TempDir(), "agent_tasks.json")
	require.NoError(t, l.Project("agent_tasks", target))
	var got agentTasksDoc
	raw, err := os.ReadFile(target)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &got))
	require.Equal(t, "appleworm.agent_tasks/v1", got.Schema)
	require.Equal(t, 1, got.CompletedTasks)
	require.Equal(t, 1, got.ClaimedArtifacts)
	require.Len(t, got.Tasks, 1)
	require.Contains(t, got.Tasks[0].Violations, "artifact-outside-writable-path")
	require.Len(t, got.Violations, 1)
	require.Equal(t, "artifact-outside-writable-path", got.Violations[0].Code)
}

func TestAppendBatchAssignsMonotonicSequencesAtomically(t *testing.T) {
	l, path := newTestLog(t)
	ctx := context.Background()
	require.NoError(t, l.Append(ctx, HuntEvent{Type: string(CueDiscovered)}))
	require.NoError(t, l.AppendBatch(ctx, []HuntEvent{
		{Type: string(CueQueued), Payload: mustJSON(t, CuePayload{CueID: "a"})},
		{Type: string(CueQueued), Payload: mustJSON(t, CuePayload{CueID: "b"})},
		{Type: string(CueDeferred), Payload: mustJSON(t, CuePayload{CueID: "c"})},
	}))
	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 4)
	for index, event := range events {
		require.Equal(t, int64(index+1), event.Seq)
	}
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	err = l.AppendBatch(ctx, []HuntEvent{{Seq: 99, Type: string(CueQueued)}})
	require.Error(t, err)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestAppendFileLockNoLostUpdateAcrossOpenInstances(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hunt_events.jsonl")
	const writers = 24

	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l, err := Open(path)
			if err != nil {
				errs <- err
				return
			}
			errs <- l.Append(context.Background(), HuntEvent{
				Type:    string(CueDiscovered),
				Payload: json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)),
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	l, err := Open(path)
	require.NoError(t, err)
	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, writers)
	for i, event := range events {
		require.Equal(t, int64(i+1), event.Seq)
	}
}

func TestAppendKeepsExistingFileAndRecoversOnlyCorruptTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	l, err := Open(path)
	require.NoError(t, err)
	require.NoError(t, l.Append(context.Background(), HuntEvent{Type: string(CueDiscovered)}))
	before, err := os.Stat(path)
	require.NoError(t, err)
	// A torn final write is repaired at open; the prior sequence remains valid.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString("{broken")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	l, err = Open(path)
	require.NoError(t, err)
	require.NoError(t, l.Append(context.Background(), HuntEvent{Type: string(CueQueued)}))
	after, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after), "ordinary append must not rewrite the whole log")
	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, int64(2), events[1].Seq)
}

func TestAppendCheckedStillSeesEntireLogAndRejectsWithoutMutation(t *testing.T) {
	l, path := newTestLog(t)
	require.NoError(t, l.Append(context.Background(), HuntEvent{Type: string(CueDiscovered)}))
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	checked := l.(interface {
		AppendBatchChecked(context.Context, []HuntEvent, func([]HuntEvent) error) error
	})
	err = checked.AppendBatchChecked(context.Background(), []HuntEvent{{Type: string(CueQueued)}}, func(events []HuntEvent) error {
		require.Len(t, events, 1)
		return fmt.Errorf("rejected by full-log check")
	})
	require.EqualError(t, err, "rejected by full-log check")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestAppendCheckedPreservesLogInode(t *testing.T) {
	l, path := newTestLog(t)
	require.NoError(t, l.Append(context.Background(), HuntEvent{Type: string(CueDiscovered)}))
	before, err := os.Stat(path)
	require.NoError(t, err)
	checked := l.(interface {
		AppendBatchChecked(context.Context, []HuntEvent, func([]HuntEvent) error) error
	})
	require.NoError(t, checked.AppendBatchChecked(context.Background(), []HuntEvent{{Type: string(CueQueued)}}, func(events []HuntEvent) error {
		require.Len(t, events, 1)
		return nil
	}))
	after, err := os.Stat(path)
	require.NoError(t, err)
	require.True(t, os.SameFile(before, after), "checked append must not rewrite the full log")
	events, err := l.ReadSince(0)
	require.NoError(t, err)
	require.Len(t, events, 2)
	require.Equal(t, int64(2), events[1].Seq)
}

func TestOpenRejectsMultipleCorruptTailLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hunt_events.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("{broken-one\n{broken-two\n"), 0o600))
	_, err := Open(path)
	require.ErrorContains(t, err, "multiple corrupt tail lines")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{broken-one\n{broken-two\n", string(raw))
}
