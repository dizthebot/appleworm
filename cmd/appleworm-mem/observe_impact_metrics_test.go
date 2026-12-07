package main

import (
	"strings"
	"testing"
)

// Measured-impact fields must only appear on finding-asserting outcomes and must
// be internally consistent. This prevents prose-only severity inflation and gives
// the red-team gate auditable numbers.
func TestObserveImpactMetricsValidation(t *testing.T) {
	cases := []struct {
		name                  string
		outcome               string
		bytesLeaked           int64
		rowsExposed           int64
		requestsAmplified     int64
		amplificationFactor   float64
		keyHoursStranded      float64
		exfilSink             string
		evidence              string
		wantErr               bool
		wantErrContains       string
	}{
		{"leak with bytes and sink", "leaked", 64, 0, 0, 0, 0, "ioregistry-readback", "", false, ""},
		{"crash with bytes via evidence", "crashed", 64, 0, 0, 0, 0, "", "work/evidence/crash.ips", false, ""},
		{"leak with rows", "leaked", 0, 1000, 0, 0, 0, "daemon-response", "", false, ""},
		{"leak with amplification", "leaked", 0, 0, 10000, 1000.0, 0, "daemon-response", "", false, ""},
		{"leak with key-hours", "leaked", 0, 0, 0, 0, 24.5, "file-content", "", false, ""},
		{"parsed with bytes rejected", "parsed", 64, 0, 0, 0, 0, "", "", true, "impact metrics may only be recorded"},
		{"killed-fp with rows rejected", "killed-fp", 0, 10, 0, 0, 0, "", "", true, "impact metrics may only be recorded"},
		{"amplification below one", "leaked", 0, 0, 0, 0.5, 0, "daemon-response", "", true, "amplification-factor must be >= 1.0"},
		{"bytes leaked without sink or crash", "leaked", 64, 0, 0, 0, 0, "", "", true, "requires a real -exfil-sink or a crashed artifact"},
		{"bytes leaked with none sink", "leaked", 64, 0, 0, 0, 0, "none", "", true, "requires a real -exfil-sink or a crashed artifact"},
		{"all zero is allowed", "parsed", 0, 0, 0, 0, 0, "", "", false, ""},
	}
	for _, tc := range cases {
		err := observeImpactMetricsError(tc.outcome, tc.bytesLeaked, tc.rowsExposed, tc.requestsAmplified,
			tc.amplificationFactor, tc.keyHoursStranded, tc.exfilSink, tc.evidence)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: error=%v, wantErr=%v", tc.name, err, tc.wantErr)
			continue
		}
		if tc.wantErrContains != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErrContains)) {
			t.Errorf("%s: error=%v, want it to contain %q", tc.name, err, tc.wantErrContains)
		}
	}
}
