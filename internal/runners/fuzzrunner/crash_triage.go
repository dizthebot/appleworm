package fuzzrunner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// knownSubmittedFnAliases are exact normalized faulting-function aliases already
// submitted to Apple. Keep this in sync with project_apple_bounty.md.
var knownSubmittedFnAliases = map[string]string{
	normalizeCrashFunction("CompressedInterleave"):           "CompressedInterleave",
	normalizeCrashFunction("CompressedInterleave4"):          "CompressedInterleave4",
	normalizeCrashFunction("decodeBlockAppleEXR"):            "decodeBlockAppleEXR",
	normalizeCrashFunction("ComputeTriangleIndices"):         "ComputeTriangleIndices",
	normalizeCrashFunction("ComputeTriangulatedFaceVarying"): "ComputeTriangulatedFaceVarying",
	normalizeCrashFunction("cche_deserialize"):               "cche_deserialize",
	normalizeCrashFunction("cche_ciphertext_coeff"):          "cche_ciphertext_coeff",
	normalizeCrashFunction("handleRxPacket"):                 "handleRxPacket",
}

// CrashTriage is a deterministic Gate-0 classification of one crash artifact.
type CrashTriage struct {
	Class       string // "novel_candidate" | "known_submitted" | "neg_dos" | "unknown_no_ips"
	Tier        string // rough: "A/B candidate" | "NEG" | "needs runtime artifact"
	FaultingFn  string
	FAR         string
	Reason      string
	Surfaceable bool // true => worth surfacing; false => log only
}

// CrashSignature is the structured dedupe identity for a fuzz crash. It avoids
// title/prose/function-substring suppression and carries the run contract fields
// needed to decide whether a later crash is the same bug.
type CrashSignature struct {
	Format         string   `json:"format,omitempty"`
	Surface        string   `json:"surface,omitempty"`
	CoverageTarget string   `json:"coverage_target,omitempty"`
	ReplayOracle   string   `json:"replay_oracle,omitempty"`
	SeedSHA256     string   `json:"seed_sha256,omitempty"`
	CrasherSHA256  string   `json:"crasher_sha256,omitempty"`
	TargetBuild    string   `json:"target_build,omitempty"`
	VictimProcName string   `json:"victim_proc_name,omitempty"`
	FaultingFn     string   `json:"faulting_fn,omitempty"`
	FARClass       string   `json:"far_class,omitempty"`
	TopFrames      []string `json:"top_frames,omitempty"`
}

func buildCrashSignature(format string, anchor DisasmAnchor, targetBuild, victimProcName, faultingFn, far, ipsText, crasherBody string) CrashSignature {
	sig := CrashSignature{
		Format:         strings.TrimSpace(format),
		Surface:        strings.TrimSpace(anchor.Surface),
		CoverageTarget: strings.TrimSpace(anchor.CoverageTarget),
		ReplayOracle:   strings.TrimSpace(anchor.ReplayOracle),
		SeedSHA256:     strings.ToLower(strings.TrimSpace(anchor.SeedSHA256)),
		TargetBuild:    strings.TrimSpace(targetBuild),
		VictimProcName: strings.TrimSpace(victimProcName),
		FaultingFn:     normalizeCrashFunction(faultingFn),
		FARClass:       farClass(far),
		TopFrames:      crashTopFrames(ipsText, 3),
	}
	if crasherBody != "" {
		sum := sha256.Sum256([]byte(crasherBody))
		sig.CrasherSHA256 = hex.EncodeToString(sum[:])
	}
	if len(sig.TopFrames) == 0 && sig.FaultingFn != "" {
		sig.TopFrames = []string{sig.FaultingFn}
	}
	return sig
}

func (sig CrashSignature) ID() string {
	canonical := sig
	canonical.CrasherSHA256 = ""
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func normalizeCrashFunction(fn string) string {
	s := strings.TrimSpace(fn)
	for _, sep := range []string{" + ", "+0x", "\t+", " at "} {
		if i := strings.Index(s, sep); i >= 0 {
			s = strings.TrimSpace(s[:i])
		}
	}
	s = strings.Trim(s, "`\"'")
	return strings.ToLower(s)
}

func submittedFindingAlias(faultingFn string) (string, bool) {
	alias, ok := knownSubmittedFnAliases[normalizeCrashFunction(faultingFn)]
	return alias, ok
}

// farIsDoS reports whether the fault address indicates NULL-deref / DoS rather
// than controlled write: FAR == 0 or a small struct offset (< 0x1000).
func farIsDoS(far string) bool {
	return farClass(far) == "null-or-small-offset"
}

func farClass(far string) string {
	f := strings.TrimSpace(strings.ToLower(far))
	if f == "" {
		return "unknown"
	}
	f = strings.TrimPrefix(f, "0x")
	v, err := strconv.ParseUint(f, 16, 64)
	if err != nil {
		return "unparsed"
	}
	if v < 0x1000 {
		return "null-or-small-offset"
	}
	return "nonzero"
}

// TriageCrashSignature applies deterministic checks before calling anything a
// new finding.
func TriageCrashSignature(faultingFn, far string) CrashTriage {
	t := CrashTriage{FaultingFn: faultingFn, FAR: far}
	if alias, ok := submittedFindingAlias(faultingFn); ok {
		t.Class = "known_submitted"
		t.Tier = "NEG (already submitted)"
		t.Reason = "faulting function exactly matches already-submitted finding alias (" + alias + "); re-reporting is a resubmission strike"
		t.Surfaceable = false
		return t
	}
	if farIsDoS(far) {
		t.Class = "neg_dos"
		t.Tier = "NEG"
		t.Reason = "FAR=" + far + " (NULL/small offset) => NULL-deref DoS, not controlled write; out of scope unless it bypasses a security boundary"
		t.Surfaceable = false
		return t
	}
	if faultingFn == "" && far == "" {
		t.Class = "unknown_no_ips"
		t.Tier = "needs runtime artifact"
		t.Reason = "crash by exit-signal but no .ips captured; faulting function + FAR unknown - re-run and collect crash report before classifying"
		t.Surfaceable = true
		return t
	}
	t.Class = "novel_candidate"
	t.Tier = "A/B candidate (verify caller-trace + FAR-in-heap)"
	t.Reason = "faulting fn '" + faultingFn + "' is not an exact submitted alias and FAR '" + far + "' is not NULL/DoS offset; novel candidate - caller-trace + confirm FAR lands in mapped heap chunk before submission"
	t.Surfaceable = true
	return t
}

func crashTopFrames(ipsText string, max int) []string {
	if max <= 0 || strings.TrimSpace(ipsText) == "" {
		return nil
	}
	if frames := crashTopFramesFromJSON(ipsText, max); len(frames) > 0 {
		return frames
	}
	return crashTopFramesFromText(ipsText, max)
}

func crashTopFramesFromJSON(ipsText string, max int) []string {
	var doc map[string]any
	if err := json.Unmarshal([]byte(ipsText), &doc); err != nil {
		return nil
	}
	threads, _ := doc["threads"].([]any)
	for _, rawThread := range threads {
		thread, _ := rawThread.(map[string]any)
		if len(thread) == 0 {
			continue
		}
		if triggered, ok := thread["triggered"].(bool); ok && !triggered {
			continue
		}
		rawFrames, _ := thread["frames"].([]any)
		var out []string
		for _, rawFrame := range rawFrames {
			frame, _ := rawFrame.(map[string]any)
			if len(frame) == 0 {
				continue
			}
			sym := stringField(frame, "symbol")
			image := stringField(frame, "image")
			if sym == "" {
				sym = stringField(frame, "function")
			}
			name := normalizeFrame(image, sym)
			if name == "" {
				continue
			}
			out = append(out, name)
			if len(out) >= max {
				return out
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func crashTopFramesFromText(ipsText string, max int) []string {
	var out []string
	for _, line := range strings.Split(ipsText, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, " in ")
		if idx < 0 {
			continue
		}
		name := normalizeCrashFunction(strings.TrimSpace(line[idx+4:]))
		if name == "" {
			continue
		}
		out = append(out, name)
		if len(out) >= max {
			return out
		}
	}
	return out
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func normalizeFrame(image, symbol string) string {
	symbol = normalizeCrashFunction(symbol)
	image = strings.ToLower(strings.TrimSpace(image))
	switch {
	case symbol != "" && image != "":
		return image + ":" + symbol
	case symbol != "":
		return symbol
	case image != "":
		return image
	default:
		return ""
	}
}

const fuzzSeenFile = "data/self-tune/fuzz-seen.txt"

type fuzzSeenRecord struct {
	ID        string         `json:"id"`
	Signature CrashSignature `json:"signature"`
}

// fuzzCrashIsNew records the first sighting of a structured crash signature.
func fuzzCrashIsNew(sig CrashSignature) bool {
	id := sig.ID()
	data, _ := os.ReadFile(fuzzSeenFile)
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if l == id {
			return false
		}
		var rec fuzzSeenRecord
		if json.Unmarshal([]byte(l), &rec) == nil && rec.ID == id {
			return false
		}
	}
	_ = os.MkdirAll(filepath.Dir(fuzzSeenFile), 0o755)
	f, err := os.OpenFile(fuzzSeenFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err == nil {
		rec := fuzzSeenRecord{ID: id, Signature: sig}
		if b, encErr := json.Marshal(rec); encErr == nil {
			_, _ = f.Write(append(b, '\n'))
		}
		_ = f.Close()
	}
	return true
}
