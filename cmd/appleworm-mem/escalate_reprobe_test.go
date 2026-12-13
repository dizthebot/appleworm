package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"
)

func TestEscalateReprobePrintSubtypesJSON(t *testing.T) {
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	cmdEscalateReprobe([]string{"-print-subtypes", "-json"})
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	var out struct {
		Subtypes map[string]string `json:"subtypes"`
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("bad json %q: %v", buf.String(), err)
	}
	for _, k := range []string{"producer-absent", "consumer-absent", "session-absent", "gui-session", "tart-vm"} {
		if out.Subtypes[k] == "" {
			t.Fatalf("missing subtype %s: %v", k, out.Subtypes)
		}
	}
}

func TestVerifyVMRecordsTartSIPOnGuestExecOnlyForConfiguredSIPOnBase(t *testing.T) {
	cases := []struct {
		sip      string
		explicit bool
		want     bool
	}{
		{"on", false, true},
		{"on", true, false},
		{"off", false, false},
		{"", true, false},
	}
	for _, c := range cases {
		if got := verifyVMRecordsTartSIPOnGuestExec(c.sip, c.explicit); got != c.want {
			t.Fatalf("sip=%q explicit=%v got %v want %v", c.sip, c.explicit, got, c.want)
		}
	}
}
