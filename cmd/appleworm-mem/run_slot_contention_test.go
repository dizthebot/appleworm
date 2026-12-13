package main

import (
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestVerifyVMRunSlotContentionIsTypedAdmissionNotTartVM(t *testing.T) {
	res := map[string]any{}
	verifyVMRunSlotContention(res, "verify-vm run-slot contention: tart fleet full: running_vms=1 cap=1 running=macos-27.2-26b118-sipon")
	if res["failure_subtype"] != learning.TartRunSlotSubtype || res["pre_target"] != true {
		t.Fatalf("contention must be typed admission, pre-target: %+v", res)
	}
	if res["evidence"] != "verify-vm run-slot contention: tart fleet full: running_vms=1 cap=1 running=macos-27.2-26b118-sipon" {
		t.Fatalf("contention evidence must be preserved verbatim: %+v", res)
	}
}

// The doctor reads the typed field alone: no contention wording in the evidence.
func TestTartVMHealthDefersTypedRunSlotContentionFromTheTypedFieldAlone(t *testing.T) {
	now := time.Now()
	busy := doctorSmokeRecord("macos-26.5-25f71-sipon", "error", now.Unix())
	busy.FailureSubtype = learning.TartRunSlotSubtype
	busy.OracleResult = "verify-vm status=error vm=appleworm-vm-1 slot held by macos-27.2-26b118-sipon"
	busy.PreTarget = true
	writeDoctorFeedbackRows(t, busy, doctorSmokeRecord("macos-26.5-25f71-sipoff", "completed_no_crash", now.Unix()))
	ok, hard, detail := tartVMHealthFromInventory(testLabResources(), tartVMInventory{Names: map[string]bool{
		"macos-26.5-25f71-sipon":  true,
		"macos-26.5-25f71-sipoff": true,
	}}, doctorHostOS{Version: "26.5", Build: "25F71"})
	if !ok || hard {
		t.Fatalf("typed run-slot contention must defer without degrading base health, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}
