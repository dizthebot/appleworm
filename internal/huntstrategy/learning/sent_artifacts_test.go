package learning

import "testing"

func TestSentArtifactRequiresFullShaAndTicket(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := RecordSentArtifact(SentArtifactRecord{SHA256: "deadbeef", Ticket: "OE1"}); err == nil {
		t.Fatal("a partial sha must be rejected (exact identity only)")
	}
	full := "36c3cde2521c26da0b5b10ae6d3772f4e719f07146fae36c205332906a752bb2"
	if _, err := RecordSentArtifact(SentArtifactRecord{SHA256: full}); err == nil {
		t.Fatal("a missing ticket must be rejected")
	}
	if _, err := RecordSentArtifact(SentArtifactRecord{SHA256: full, Ticket: "OE9000000000027"}); err != nil {
		t.Fatalf("valid row: %v", err)
	}
	if tk, ok := SentArtifactTicket(full); !ok || tk != "OE9000000000027" {
		t.Fatalf("exact sha lookup must return the ticket, got %q ok=%v", tk, ok)
	}
	if _, ok := SentArtifactTicket(full[:40]); ok {
		t.Fatal("a sha prefix must NOT match (exact 64-hex only)")
	}
}

func TestNormalizeSentArtifactSHA(t *testing.T) {
	full := "36C3CDE2521C26DA0B5B10AE6D3772F4E719F07146FAE36C205332906A752BB2"
	got, ok := NormalizeSentArtifactSHA(" " + full + " ")
	if !ok || got != "36c3cde2521c26da0b5b10ae6d3772f4e719f07146fae36c205332906a752bb2" {
		t.Fatalf("normalize full sha got %q ok=%v", got, ok)
	}
	if _, ok := NormalizeSentArtifactSHA(full[:40]); ok {
		t.Fatal("partial sha must not normalize")
	}
}
