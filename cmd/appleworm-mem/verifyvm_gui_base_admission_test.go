package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

func TestVerifyVMGUIBaseAdmission(t *testing.T) {
	lab := labresources.Resources{}
	lab.Tart.Bases = []labresources.Base{{Name: "unverified"}, {Name: "verified", AquaVerified: true}}
	if err := verifyVMGUIBaseAdmission(lab, "unverified", true); err == nil || !strings.Contains(err.Error(), "no verified guest Aqua session") {
		t.Fatalf("unverified GUI base must fail before clone: %v", err)
	}
	if err := verifyVMGUIBaseAdmission(lab, "verified", true); err != nil {
		t.Fatalf("verified GUI base must remain admitted: %v", err)
	}
	if err := verifyVMGUIBaseAdmission(lab, "unverified", false); err != nil {
		t.Fatalf("headless use must remain admitted: %v", err)
	}
	if err := verifyVMGUIBaseAdmission(lab, "unknown", true); err == nil {
		t.Fatal("unregistered GUI base must fail")
	}
}
