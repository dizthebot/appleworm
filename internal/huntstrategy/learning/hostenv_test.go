package learning

import "testing"

func TestHostEnvEqual(t *testing.T) {
	base := &HostEnv{Host: "runtime-host.example", Build: "25G72", LockdownMode: false, SIPEnabled: false}

	same := &HostEnv{Host: "runtime-host.example", Build: "25G72", LockdownMode: false, SIPEnabled: false}
	if !base.Equal(same) {
		t.Error("identical snapshots reported unequal")
	}

	// The exact contamination this field exists to catch: same machine, same build,
	// Lockdown flipped.
	lockdown := &HostEnv{Host: "runtime-host.example", Build: "25G72", LockdownMode: true, SIPEnabled: false}
	if base.Equal(lockdown) {
		t.Error("lockdown drift reported equal")
	}

	sip := &HostEnv{Host: "runtime-host.example", Build: "25G72", LockdownMode: false, SIPEnabled: true}
	if base.Equal(sip) {
		t.Error("sip drift reported equal")
	}

	build := &HostEnv{Host: "runtime-host.example", Build: "25F80", LockdownMode: false, SIPEnabled: false}
	if base.Equal(build) {
		t.Error("build drift reported equal")
	}

	host := &HostEnv{Host: "m5.local", Build: "25G72", LockdownMode: false, SIPEnabled: false}
	if base.Equal(host) {
		t.Error("host drift reported equal")
	}

	var nilEnv *HostEnv
	if nilEnv.Equal(base) {
		t.Error("nil compared equal to a populated snapshot")
	}
	if !nilEnv.Equal(nil) {
		t.Error("nil should equal nil")
	}
}

func TestDescribeHostEnv(t *testing.T) {
	got := describeHostEnv(&HostEnv{Host: "runtime-host.example", Build: "25G72", LockdownMode: true, SIPEnabled: false})
	want := "runtime-host.example/25G72 lockdown=ON sip=off"
	if got != want {
		t.Errorf("describeHostEnv = %q, want %q", got, want)
	}
	if got := describeHostEnv(nil); got != "unknown" {
		t.Errorf("describeHostEnv(nil) = %q, want unknown", got)
	}
	// Missing fields must not render as an empty, misleading string.
	if got := describeHostEnv(&HostEnv{}); got != "unknown-host/unknown-build lockdown=off sip=off" {
		t.Errorf("describeHostEnv(empty) = %q", got)
	}
}

func TestCaptureHostEnvIsCachedAndNonNil(t *testing.T) {
	first := CaptureHostEnv()
	if first == nil {
		t.Fatal("CaptureHostEnv returned nil")
	}
	if second := CaptureHostEnv(); !second.Equal(first) || second.NestedSandboxExec != first.NestedSandboxExec {
		t.Error("CaptureHostEnv should return the cached machine posture")
	}
}

func TestCaptureHostEnvRecordsHunterNestedSandboxPosture(t *testing.T) {
	t.Setenv(HunterSourceSandboxEnv, HunterSourceSandboxEnforced)
	wrapped := CaptureHostEnv()
	if wrapped.NestedSandboxExec != NestedSandboxExecUnavailable {
		t.Fatalf("inside hunter wrapper nested_sandbox_exec = %q, want %q", wrapped.NestedSandboxExec, NestedSandboxExecUnavailable)
	}
	t.Setenv(HunterSourceSandboxEnv, "")
	plain := CaptureHostEnv()
	if plain.NestedSandboxExec != "" {
		t.Fatalf("outside hunter wrapper nested_sandbox_exec = %q, want empty", plain.NestedSandboxExec)
	}
	// The seat field is not machine posture: rows from wrapped hunters and the unwrapped
	// overseer on the same host/build must not be reported as host-env drift.
	if !wrapped.Equal(plain) {
		t.Fatal("nested_sandbox_exec must not affect host posture equality")
	}
	t.Setenv(HunterSourceSandboxEnv, "disabled")
	if got := CaptureHostEnv().NestedSandboxExec; got != "" {
		t.Fatalf("non-enforced value must not mark nested sandbox unavailable, got %q", got)
	}
}
