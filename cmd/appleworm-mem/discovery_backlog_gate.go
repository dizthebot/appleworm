package main

import (
	"fmt"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Discovery backlog gate: stop generating NEW leads while the queue is full of fresh leads nobody
// has worked yet.
//
// Measured on the live ledger 2026-07-31, 7.6 days / 6881 observations:
//
//	escalation open   511 -> stage: primitive 506, artifact 5
//	escalation captured 0
//	open leads with attempts == 0: 221 of 511  (43%)
//	artifact-bearing outcomes: 52/6881 = 0.76%
//
// 43% of the open queue had never been attempted even once, while the loop kept minting more. That
// is not a pipeline, it is a backlog: leads are created faster than they are converted, which
// dilutes attention and inflates the queue without producing artifacts. Working 20 leads three
// times beats touching 200 once, and conversion (primitive -> artifact -> captured) is where the
// funnel is actually closed.
//
// The gate is deliberately one-directional: it suppresses DISCOVERY kinds only. Conversion,
// escalation, packaging, and repair lanes are never blocked -- draining the backlog is exactly what
// should still run.
//
// Stale zero-attempt rows (older than staleUnattemptedThreshold) are NOT counted as real backlog.
// They are queue rot: leads minted but never leased, often because the cycle that created them
// died, the required cache never arrived, or the row is a duplicate. Counting them lets the
// freeze persist indefinitely while the loop emits ever more blocker-unlock meta-tasks. Live
// 2026-08-02: 369/709 open leads unattempted, but 210 of those were older than 2 days; ignoring
// the stale ones dropped the effective ratio below the freeze threshold and let conversion work
// resume.
//
// The gate also owns the SCHEDULING half of the same measurement. Freezing discovery only stops the
// backlog growing; on its own it never drains it, and the 506 -> 5 primitive -> artifact cliff above
// (the stage census is typed: Escalation.Stage, never a note) sat unchanged because nothing turned
// that number into conversion work. DiscoveryBacklogState now carries the census, reports the cliff,
// and sizes the finishing lane (yieldNextFromFinishingLane) from it: a healthy funnel keeps a small
// standing presence of finish-me rows, a large cliff raises emission to the hard bound. The
// discovery freeze itself is unchanged.

// discoveryYieldKinds are the SPECULATIVE lead-minting lanes withheld while the backlog is frozen.
// NOTE: "new-surface-scout" is deliberately NOT here (removed 2026-10-23, conversion-deadlock fix).
// yieldNextFromApprovedResearchScouts only emits cues that are HUMAN-APPROVED (or operator-seeded) AND
// priority>=90 — pre-vetted high-value neglected-surface deep-hunt targets, not speculative churn.
// Freezing them starved the hunter of EVERY neglected-surface lead while an undrainable 983-primitive
// backlog (open->primitive, 0 captured ever; finishing lane inert) kept discovery permanently frozen.
// That deadlock left the hunter diffing patched CVEs with 752 priority>=90 neglected-surface cues
// (PCC/Spotlight-TCC/coreaudiod/AWDL/Gatekeeper/SMB+WebDAV) frozen out. Approved scouts must flow even
// when the backlog is full; only the genuinely speculative minting lanes below are withheld.
var discoveryYieldKinds = map[string]bool{
	"lead-brainstorm":    true,
	"brainstorm":         true,
	"chain-synthesis":    true,
	"hardware-synthesis": true,
}

// staleUnattemptedThreshold is how long a zero-attempt open row can sit before it is treated as
// queue rot rather than legitimate backlog. See the package comment for the live rationale.
const staleUnattemptedThreshold = 48 * time.Hour

// DiscoveryBacklogState is the typed signal the gate reads: counts from the escalation ledger, not
// prose.
type DiscoveryBacklogState struct {
	Open             int
	Unattempted      int
	StaleUnattempted int
	Captured         int
	// Primitive and Artifact are the typed stage census of the open queue. Primitive counts the
	// leads parked on the sub-artifact conversion rung (a reached primitive with NO distinct-victim
	// Gate-0 artifact yet); Artifact counts the leads that have climbed to the artifact rung or
	// higher. Their ratio is the primitive -> artifact cliff (live 2026-07-31: 506 vs 5).
	Primitive int
	Artifact  int
	// Boundary counts the leads parked on the sub-primitive depth rung: a PROVEN boundary (the
	// privileged victim ingested attacker input across it and responded) with NO primitive yet.
	// These are finishing-lane depth targets whose un-hunted angles must be driven to a primitive.
	Boundary int
}

// EffectiveUnattempted is the count used for the freeze decision: fresh zero-attempt rows only.
func (s DiscoveryBacklogState) EffectiveUnattempted() int {
	n := s.Unattempted - s.StaleUnattempted
	if n < 0 {
		return 0
	}
	return n
}

// UnattemptedRatio is 0 when the queue is empty. It uses effective unattempted (fresh) rows, so
// stale rot does not keep discovery frozen indefinitely.
func (s DiscoveryBacklogState) UnattemptedRatio() float64 {
	if s.Open <= 0 {
		return 0
	}
	return float64(s.EffectiveUnattempted()) / float64(s.Open)
}

// DiscoveryBacklogFromEscalations builds the state from open escalation rows. `now` is injected for
// deterministic tests.
func DiscoveryBacklogFromEscalations(open []learning.Escalation, captured int, now time.Time) DiscoveryBacklogState {
	st := DiscoveryBacklogState{Open: len(open), Captured: captured}
	for _, e := range open {
		switch e.Stage {
		case learning.StageBoundary:
			st.Boundary++
		case learning.StagePrimitive:
			st.Primitive++
		case learning.StageArtifact, learning.StageControl, learning.StageFlag, learning.StagePC, learning.StageRCE:
			st.Artifact++
		}
		if e.Attempts == 0 {
			st.Unattempted++
			age := now.Sub(time.Unix(e.OpenedUnix, 0))
			if age >= staleUnattemptedThreshold {
				st.StaleUnattempted++
			}
		}
	}
	return st
}

const (
	// Freeze discovery when this share of the open queue has never been attempted AND the queue is
	// large enough that the ratio is meaningful.
	discoveryFreezeRatio   = 0.35
	discoveryFreezeMinOpen = 40
)

// DiscoveryFrozen reports whether new-lead generation should be suppressed, with the reason.
func DiscoveryFrozen(st DiscoveryBacklogState) (bool, string) {
	if st.Open < discoveryFreezeMinOpen {
		return false, ""
	}
	if st.UnattemptedRatio() < discoveryFreezeRatio {
		return false, ""
	}
	return true, fmt.Sprintf(
		"discovery frozen: %d/%d open leads (%.0f%%) have attempts=0 and captured=%d; "+
			"convert the backlog before minting more leads (%d stale zero-attempt rows ignored for freeze)",
		st.Unattempted, st.Open, 100*st.UnattemptedRatio(), st.Captured, st.StaleUnattempted)
}

// SuppressDiscoveryKind reports whether this yield kind should be withheld under the freeze.
// Conversion, escalation, packaging and repair lanes are never suppressed.
func SuppressDiscoveryKind(kind string, frozen bool) bool {
	return frozen && discoveryYieldKinds[kind]
}

const (
	// finishingLaneBaseRows is the standing finish-me emission while the funnel is healthy: reached
	// primitives always have a presence in the queue, they never go dark.
	finishingLaneBaseRows = 4
	// finishingLaneCliffRows is the emission while the primitive -> artifact cliff is large, and the
	// hard bound either way (a finish-me row is a whole cycle of work, not a log line).
	finishingLaneCliffRows = 8
	// The cliff needs a queue large enough that the ratio is meaningful (same reasoning as
	// discoveryFreezeMinOpen) and primitives outnumbering artifacts by at least finishingCliffRatio.
	// Live 2026-07-31: 506 vs 5 clears both by an order of magnitude.
	finishingCliffMinPrimitives = 20
	finishingCliffRatio         = 10
)

// PrimitiveArtifactCliff reports whether reached primitives are piling up far faster than they reach
// a distinct-victim artifact. Typed counts only.
func (s DiscoveryBacklogState) PrimitiveArtifactCliff() bool {
	if s.Primitive < finishingCliffMinPrimitives {
		return false
	}
	return s.Primitive >= finishingCliffRatio*maxInt(s.Artifact, 1)
}

// FinishingLaneRows is how many finish-me rows the finishing lane should emit this call: none when no
// primitive is held, finishingLaneBaseRows while the funnel is healthy, finishingLaneCliffRows once the
// cliff is large. This is the hook that turns the measured funnel into scheduled conversion work.
func (s DiscoveryBacklogState) FinishingLaneRows() int {
	switch {
	case s.Primitive <= 0 && s.Boundary <= 0:
		return 0
	case s.PrimitiveArtifactCliff():
		return finishingLaneCliffRows
	default:
		return finishingLaneBaseRows
	}
}

// FunnelSummary renders the stage census for operator logs and row explanations. Nothing gates on
// its text.
func (s DiscoveryBacklogState) FunnelSummary() string {
	return fmt.Sprintf("open %d -> primitive %d, artifact %d, captured %d", s.Open, s.Primitive, s.Artifact, s.Captured)
}
