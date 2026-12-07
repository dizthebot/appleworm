package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// sent_artifacts.go is the EXACT-identity half of sent-dup detection. The coarse
// submitted-surface overlap (component tokens) over-flags because a component is
// not a bug; this ledger joins on the sha256 of the distinct-victim runtime
// artifact that was actually sent to Apple. An open escalation whose
// RetainedArtifactSHA is in here is the same bug, regardless of surface/strategy
// drift; the precise signal that would have auto-caught browser-webcontent
// (retained IPS 36c3cde2... == sent OE9000000000027 / CVE-2026-64718).

const sentArtifactFileName = "sent_artifacts.jsonl"

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NormalizeSentArtifactSHA returns a normalized sha256 only when it is the full
// exact 64-hex identity used by the sent-artifact ledger.
func NormalizeSentArtifactSHA(sha string) (string, bool) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !sha256Re.MatchString(sha) {
		return "", false
	}
	return sha, true
}

// SentArtifactRecord maps a sent runtime-artifact sha256 to its Apple ticket.
type SentArtifactRecord struct {
	Unix   int64  `json:"unix"`
	SHA256 string `json:"sha256"`
	Ticket string `json:"ticket"`
	Lead   string `json:"lead,omitempty"`
	Note   string `json:"note,omitempty"`
}

func sentArtifactPath() string { return dataPath(sentArtifactFileName) }

// RecordSentArtifact appends a (sha256 to ticket) row. A full 64-hex sha and a
// ticket are required; the sha is the identity, so a partial/invalid one is refused.
func RecordSentArtifact(rec SentArtifactRecord) (SentArtifactRecord, error) {
	var ok bool
	rec.SHA256, ok = NormalizeSentArtifactSHA(rec.SHA256)
	rec.Ticket = strings.TrimSpace(rec.Ticket)
	if !ok {
		return SentArtifactRecord{}, fmt.Errorf("sent-artifact: -sha must be a full 64-hex sha256")
	}
	if rec.Ticket == "" {
		return SentArtifactRecord{}, fmt.Errorf("sent-artifact: -ticket required")
	}
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return SentArtifactRecord{}, err
	}
	line = append(line, '\n')
	if err := appendLineLocked(sentArtifactPath(), line); err != nil {
		return SentArtifactRecord{}, err
	}
	return rec, nil
}

// ReadSentArtifacts returns all rows (oldest first).
func ReadSentArtifacts() []SentArtifactRecord {
	f, err := os.Open(sentArtifactPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []SentArtifactRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r SentArtifactRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// SentArtifactTicket returns the ticket a sha256 was sent under, if any. Match is
// exact 64-hex equality; never a prefix or substring.
func SentArtifactTicket(sha string) (string, bool) {
	var ok bool
	sha, ok = NormalizeSentArtifactSHA(sha)
	if !ok {
		return "", false
	}
	for _, r := range ReadSentArtifacts() {
		if r.SHA256 == sha {
			return r.Ticket, true
		}
	}
	return "", false
}
