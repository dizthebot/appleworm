package main

import (
	"strings"
	"testing"
)

func TestVerifyVMGUIUserCommandWrapsAsConsoleUser(t *testing.T) {
	got := verifyVMGUIUserCommand("echo 'hi'; id -u")
	for _, want := range []string{"/dev/console", "launchctl asuser", "sudo -u", "/bin/sh -c"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if verifyVMGUIUserCommand("  ") != "  " {
		t.Fatal("empty command must stay unchanged (no control configured)")
	}
}
