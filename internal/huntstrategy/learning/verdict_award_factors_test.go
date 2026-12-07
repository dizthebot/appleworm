package learning

import (
	"reflect"
	"strings"
	"testing"
)

// Apple's award letter for a paid Wireless Proximity report named three typed reasons for the
// reduced award (userspace DriverKit victim, register control rather than PC/arbitrary write,
// active-session precondition) plus report accuracy. Before this field those reasons could only
// live in Note prose, which no gate or digest may read, so the loop kept shipping the same rung.

func TestVerdictAwardFactorsCanonicalizedAndSurfacedInSummary(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Ticket: "OE-AW", Surface: "wireless dext overflow", Class: "memory-safety-codec", Status: "paid",
		AwardFactors: []string{" Register-Control-Only ", "userspace-victim", "register-control-only"}})
	vs := LoadVerdicts()
	if len(vs) != 1 {
		t.Fatalf("want one verdict row, got %d", len(vs))
	}
	if got, want := vs[0].AwardFactors, []string{AwardFactorRegisterControlOnly, AwardFactorUserspaceVictim}; !reflect.DeepEqual(got, want) {
		t.Fatalf("award factors must be trimmed, lower-cased, de-duplicated and sorted: got %v want %v", got, want)
	}
	s := VerdictSummary()
	for _, want := range []string{"APPLE AWARD DISCOUNTS", AwardFactorRegisterControlOnly, AwardFactorUserspaceVictim, "arbitrary write"} {
		if !strings.Contains(s, want) {
			t.Fatalf("summary must surface typed award discounts and their steer (%q missing):\n%s", want, s)
		}
	}
}

func TestVerdictAwardFactorsCarryForwardAcrossStatusRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE-AW", Surface: "s", Status: "accepted", AwardFactors: []string{AwardFactorDeviceStateRequired}})
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE-AW", Surface: "s", Status: "paid", USD: 1000})
	latest := latestVerdicts()["OE-AW"]
	if latest.Status != "paid" || !reflect.DeepEqual(latest.AwardFactors, []string{AwardFactorDeviceStateRequired}) {
		t.Fatalf("a later status row must not erase the award factors of the same ticket, got %+v", latest)
	}
}

func TestParseAwardFactorsRejectsUnknown(t *testing.T) {
	if _, err := ParseAwardFactors("register-control-only,made-up-factor"); err == nil {
		t.Fatal("an unknown award factor must be surfaced as an error, never silently dropped")
	}
	got, err := ParseAwardFactors("userspace-victim, device-state-required,,")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{AwardFactorDeviceStateRequired, AwardFactorUserspaceVictim}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseAwardFactors: got %v want %v", got, want)
	}
}
