package types

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSelfTuneFixTolerantUnmarshal(t *testing.T) {
	// string value + string confidence (the normal case)
	var a SelfTuneFix
	if err := json.Unmarshal([]byte(`{"kind":"prompt","target":"synth","value":"append this","confidence":"high"}`), &a); err != nil {
		t.Fatalf("string case: %v", err)
	}
	if a.Value != "append this" || a.Confidence != "high" {
		t.Fatalf("string case mangled: %q %q", a.Value, a.Confidence)
	}
	// OBJECT value (variant_area) — used to drop the whole fix; must now survive as raw JSON
	var b SelfTuneFix
	if err := json.Unmarshal([]byte(`{"kind":"variant_area","value":{"area":"X","max_leads":3},"confidence":0.88}`), &b); err != nil {
		t.Fatalf("object case: %v", err)
	}
	if !strings.Contains(b.Value, `"area"`) {
		t.Fatalf("object value lost: %q", b.Value)
	}
	// number confidence coerced to string
	if b.Confidence != "0.88" {
		t.Fatalf("number confidence: %q", b.Confidence)
	}
	// the variant_area re-parse path must still work on the raw value
	var va struct{ Area string `json:"area"` }
	if json.Unmarshal([]byte(b.Value), &va) != nil || va.Area != "X" {
		t.Fatalf("variant re-parse failed: %q", b.Value)
	}
}
