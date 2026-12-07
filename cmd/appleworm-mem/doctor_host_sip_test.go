package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

func hostSIPLabResources(expected string) labresources.Resources {
	res := testLabResources()
	res.RuntimeHost = "m2"
	res.Hosts = []labresources.Host{{
		ID:          "m2",
		Role:        "appleworm-runtime",
		Status:      "active",
		ExpectedSIP: expected,
	}}
	return res
}

func TestDoctorHostSIPRejectsDisabledRuntimeHostWhenExpectedOn(t *testing.T) {
	ok, hard, detail := doctorHostSIPFromStatus(
		hostSIPLabResources("on"),
		"System Integrity Protection status: disabled.\n",
		nil,
	)
	if ok || !hard {
		t.Fatalf("disabled bare-metal SIP must hard-fail when expected_sip=on, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	for _, want := range []string{"runtime_host=m2", "expected_sip=on", "actual_sip=off", "Recovery", "verify-vm -sip-on"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestDoctorHostSIPAcceptsEnabledRuntimeHostWhenExpectedOn(t *testing.T) {
	ok, hard, detail := doctorHostSIPFromStatus(
		hostSIPLabResources("on"),
		"System Integrity Protection status: enabled.\n",
		nil,
	)
	if !ok || hard {
		t.Fatalf("enabled bare-metal SIP should pass, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "actual_sip=on") {
		t.Fatalf("detail must name measured SIP state: %s", detail)
	}
}

func TestDoctorHostSIPAcceptsDisabledRuntimeHostWhenExpectedOff(t *testing.T) {
	ok, hard, detail := doctorHostSIPFromStatus(
		hostSIPLabResources("off"),
		"System Integrity Protection status: disabled.\n",
		nil,
	)
	if !ok || hard {
		t.Fatalf("disabled bare-metal SIP should pass when expected_sip=off, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	for _, want := range []string{"runtime_host=m2", "expected_sip=off", "actual_sip=off"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestDoctorHostSIPSkipsWhenExpectationUnset(t *testing.T) {
	res := testLabResources()
	res.RuntimeHost = "m2"
	res.Hosts = []labresources.Host{{ID: "m2", Role: "appleworm-runtime", Status: "active"}}
	ok, hard, detail := doctorHostSIPFromStatus(
		res,
		"System Integrity Protection status: disabled.\n",
		nil,
	)
	if !ok || hard {
		t.Fatalf("unset expected_sip must not create a false alarm, got ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if !strings.Contains(detail, "expected_sip unset") {
		t.Fatalf("detail must explain the skipped gate: %s", detail)
	}
}
