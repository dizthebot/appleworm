package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestFocusClassesSingleSource validates config/win_classes.json -- the one source the JS fleet
// orchestrator (runner/hunt-orchestrator.mjs), runner/mlx-ondemand.mjs, and scripts/self_audit.py
// all read -- against the Go coverage taxonomy. It guards the 2026-10-23 scattered-shared-state
// drift-audit cluster #5: the focus-rotation list was hand-copied across those three files and
// drifted, with runner/mlx-ondemand.mjs stranded at an old 10-class set missing 8 classes
// (including the Apple-paid sandbox-escape / browser-sandbox-escape / wireless-proximity-0click).
// The curated focus list is distinct from FlagCapableClasses() (the flag-capability classifier)
// and from CoverageClassNames() (the full taxonomy); every focus_class must be a coverage class
// or a documented meta_class. See CLAUDE.md single-source-of-truth HARD RULE.
func TestFocusClassesSingleSource(t *testing.T) {
	path := filepath.Join("..", "..", "..", "config", "win_classes.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var cfg struct {
		FocusClasses      []string `json:"focus_classes"`
		MemcorruptClasses []string `json:"memcorrupt_classes"`
		RotationDropped   []string `json:"rotation_dropped"`
		FocusFrames       []string `json:"focus_frames"`
		MetaClasses       []string `json:"meta_classes"`
		PaidFloor         []string `json:"paid_floor"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	if len(cfg.FocusClasses) == 0 {
		t.Fatal("focus_classes is empty")
	}

	coverage := map[string]bool{}
	for _, c := range CoverageClassNames() {
		coverage[c] = true
	}
	meta := map[string]bool{}
	for _, c := range cfg.MetaClasses {
		meta[c] = true
		if coverage[c] {
			t.Errorf("meta_class %q is actually a Go coverage class; remove it from meta_classes", c)
		}
	}
	focus := map[string]bool{}
	for _, c := range cfg.FocusClasses {
		focus[c] = true
		if !coverage[c] && !meta[c] {
			t.Errorf("focus_class %q is neither a Go coverage class nor a listed meta_class (typo/drift?)", c)
		}
	}
	dropped := map[string]bool{}
	for _, c := range cfg.RotationDropped {
		dropped[c] = true
		if !focus[c] {
			t.Errorf("rotation_dropped class %q is not in focus_classes", c)
		}
	}
	for _, c := range cfg.PaidFloor {
		if !focus[c] {
			t.Errorf("paid_floor class %q missing from focus_classes -- the fleet cannot focus a class Apple pays for", c)
		}
		if dropped[c] {
			t.Errorf("paid_floor class %q is in rotation_dropped -- removed from frame rotation", c)
		}
	}
	for _, c := range cfg.MemcorruptClasses {
		if !focus[c] {
			t.Errorf("memcorrupt_class %q missing from focus_classes", c)
		}
	}
	// Regression guard for the crit/paid classes the 2026-11-11 crit-steer added; dropping any of
	// them from the focus list re-breaks allocation to the classes Apple pays for.
	for _, c := range []string{"kernel-memory-corruption", "sandbox-escape", "lifetime-uaf", "browser-sandbox-escape", "wireless-proximity-0click"} {
		if !focus[c] {
			t.Errorf("drift-audit #5 regression: %q dropped from focus_classes again", c)
		}
	}
	// Every non-dropped focus class must appear in a focus frame, else the round-robin never gives
	// it airtime (the same invariant self_audit.py asserts, mirrored here against the JSON).
	framed := map[string]bool{}
	for _, fr := range cfg.FocusFrames {
		start := 0
		for i := 0; i <= len(fr); i++ {
			if i == len(fr) || fr[i] == ',' {
				framed[fr[start:i]] = true
				start = i + 1
			}
		}
	}
	for _, c := range cfg.FocusClasses {
		if dropped[c] {
			if framed[c] {
				t.Errorf("rotation_dropped class %q leaked into a focus frame", c)
			}
			continue
		}
		if !framed[c] {
			t.Errorf("focus_class %q appears in no focus_frame -- starved from rotation", c)
		}
	}
}
