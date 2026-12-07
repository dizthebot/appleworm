package main

import "testing"

func TestParseVerificationEvidenceArgv(t *testing.T) {
	argv, err := parseVerificationEvidenceArgv(`["go","test","./internal/runners/huntlog"]`)
	if err != nil {
		t.Fatalf("parseVerificationEvidenceArgv: %v", err)
	}
	if len(argv) != 3 || argv[0] != "go" || argv[2] != "./internal/runners/huntlog" {
		t.Fatalf("argv=%#v", argv)
	}
	if _, err := parseVerificationEvidenceArgv(`["go",""]`); err == nil {
		t.Fatal("empty argv element accepted")
	}
	if _, err := parseVerificationEvidenceArgv(`go test ./...`); err == nil {
		t.Fatal("non-JSON argv accepted")
	}
}
