package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The pixel-proof gate for render/thumbnail leaks used to match renderLeakRe against the
// FREE-TEXT Note. Measured 2026-09-03 on lead finding-audit:ignored-submission-reaudit
// (row unix=1788327703): surface `variant-diff:usd-gltf-importskeletons` and strategy
// `cve-variant-analysis` both matched false, but the note matched TRUE on the token
// "QuickLook" inside the sentence "QuickLook/Hydra lane dead: usdGltf_plugin needs
// com.apple.private.usd.enableusdgltf". The gate read that DENIAL as a claim and stamped a
// real lldb-in-Preview OOB-read artifact "lacks pixel/content proof".
//
// The gate now keys on structured signals only: Surface, Strategy, and the typed
// RenderLeakClaim opt-in.

func leakResult(t *testing.T, r AttemptResult, evidenceBody string) AttemptResult {
	t.Helper()
	r.Outcome = "leaked"
	if evidenceBody != "" {
		p := filepath.Join(t.TempDir(), "leak_evidence.txt")
		if err := os.WriteFile(p, []byte(evidenceBody), 0o600); err != nil {
			t.Fatal(err)
		}
		r.Evidence = p
	}
	return r
}

// THE FIX: a note that merely mentions (or rules out) a QuickLook lane is not a claim.
func TestRenderLeakGateIgnoresNoteProse(t *testing.T) {
	r := leakResult(t, AttemptResult{
		Surface:  "variant-diff:usd-gltf-importskeletons",
		Strategy: "cve-variant-analysis",
		Note:     "QuickLook/Hydra lane dead: usdGltf_plugin needs com.apple.private.usd.enableusdgltf. Victim=Preview.app, OOB read under lldb.",
	}, "OOB_READ=1 leaked kernel pointer 0xffffff8012340000 not supplied by caller\n")

	if renderLeakClassClaimed(r) {
		t.Fatal("a note that names a ruled-out QuickLook lane must not put the row in the render-leak class")
	}
	if reason := artifactRejectionReason(r); strings.Contains(reason, "pixel/content proof") {
		t.Fatalf("note prose must not trigger the pixel-proof rejection; got %q", reason)
	}
}

// OPPOSITE EDGE: a genuinely thumbnail-named surface or strategy is still gated, fail-closed.
func TestRenderLeakGateStillFiresOnStructuredRoutingFields(t *testing.T) {
	for name, r := range map[string]AttemptResult{
		"surface":  {Surface: "quicklook-thumbnail-oob", Strategy: "cve-variant-analysis"},
		"strategy": {Surface: "modelio-usd", Strategy: "qlthumbnail-content-differential"},
		"opt-in":   {Surface: "modelio-usd", Strategy: "cve-variant-analysis", RenderLeakClaim: true},
	} {
		r := leakResult(t, r, "returned a 512x512 image to the unauthorized caller\n")
		if !renderLeakClassClaimed(r) {
			t.Fatalf("%s: render-leak class must still be recognised from structured signals", name)
		}
		if !strings.Contains(artifactRejectionReason(r), "pixel/content proof") {
			t.Fatalf("%s: thumbnail leak without pixel proof must still be rejected", name)
		}
		if HasArtifact(r) {
			t.Fatalf("%s: thumbnail leak without pixel proof must not bank", name)
		}
	}
}

// MUST STILL PASS: a real thumbnail leak WITH pixel proof is unaffected by the change.
func TestRenderLeakGateAdmitsPixelProof(t *testing.T) {
	r := leakResult(t, AttemptResult{
		Surface:  "quicklook-thumbnail-oob",
		Strategy: "sandbox-tcc-bypass",
		Note:     "unauthorized caller received real content; gray icon control differs",
	}, "pixel diff vs gray icon control: 41288 differing pixels, r245 magenta canary visible\n")

	if !HasArtifact(r) {
		t.Fatalf("thumbnail leak with pixel proof must still bank; reason=%q", artifactRejectionReason(r))
	}
}

// The typed opt-in must not be inferable from wording: only the field turns it on.
func TestRenderLeakClaimIsStructuredOnly(t *testing.T) {
	r := leakResult(t, AttemptResult{
		Surface:  "modelio-usd",
		Strategy: "cve-variant-analysis",
		Note:     "RenderLeakClaim: true render leak thumbnail quicklook qlthumbnail",
	}, "OOB_READ=1 leaked heap slide the caller never supplied\n")

	if renderLeakClassClaimed(r) {
		t.Fatal("render-leak class must come from the typed field, never from note wording")
	}
}
