package pocrunner

import (
	"strings"
)

// VictimProcGate is a post-execute listener that classifies a crash as self-
// inflicted when the crashing process is one of our own harnesses rather than a
// distinct Apple victim.
func VictimProcGate(event interface{}) error {
	e, ok := event.(PostExecuteEvent)
	if !ok || e.Result == nil {
		return nil
	}
	res := e.Result
	crashText := strings.ToLower(res.ArtifactText)
	if crashText == "" {
		crashText = strings.ToLower(res.Observation.IPSText)
	}
	if crashText == "" && len(res.NewReports) > 0 {
		// Fall back to the first new report path if no text was captured.
		crashText = strings.ToLower(res.NewReports[0])
	}
	if crashText == "" {
		if res.Crashed || res.Verified {
			res.Gate0Status = "GATE0_PASS"
		}
		return nil
	}

	procName := jsonStringField(crashText, "procname")
	if procName == "" {
		procName = jsonStringField(crashText, "process")
	}
	procPath := strings.ReplaceAll(jsonStringField(crashText, "procpath"), "\\/", "/")

	// Known APPLEWORM self identifiers.
	selfIdentifiers := []string{"com.appleworm", "appleworm-daemon", "appleworm"}
	for _, id := range selfIdentifiers {
		if strings.Contains(procName, id) || strings.Contains(procPath, id) || strings.Contains(crashText, id) {
			res.Gate0Status = "HOLD_SELF_INFLECTED"
			res.VictimProcName = procName
			return nil
		}
	}

	// If the harness binary we built matches the crashing process, it is self-inflicted.
	harnesses := harnessNames(e.Run)
	for _, h := range harnesses {
		if h != "" && (strings.Contains(procName, h) || strings.Contains(procPath, h)) {
			res.Gate0Status = "HOLD_SELF_INFLECTED"
			res.VictimProcName = procName
			return nil
		}
	}

	if res.Crashed || res.Verified {
		res.Gate0Status = "GATE0_PASS"
	}
	return nil
}

// harnessNames derives the local PoC binary/source names a PocRun builds and
// runs, so the victim gate can recognize a self-inflicted crash.
func harnessNames(in PocRun) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for name := range in.PocFiles {
		if isSourceFile(name) {
			add(name)
		}
	}
	for _, cmd := range in.Setup {
		toks := strings.Fields(cmd)
		for i := 0; i+1 < len(toks); i++ {
			if toks[i] == "-o" {
				add(toks[i+1])
			}
		}
	}
	if f := firstField(in.Trigger); isLocalPath(f) {
		add(f)
	}
	return out
}

func isSourceFile(name string) bool {
	for _, ext := range []string{".c", ".m", ".mm", ".cpp", ".cc", ".swift"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func isLocalPath(s string) bool {
	return strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "/")
}

// jsonStringField returns the string value of "key":"value" in lower-cased
// .ips text, or "" if absent. Tolerates whitespace around the colon; path
// values hold no quote.
func jsonStringField(h, key string) string {
	i := strings.Index(h, "\""+key+"\"")
	if i < 0 {
		return ""
	}
	rest := h[i+len(key)+2:]
	c := strings.IndexByte(rest, ':')
	if c < 0 {
		return ""
	}
	rest = rest[c+1:]
	o := strings.IndexByte(rest, '"')
	if o < 0 {
		return ""
	}
	rest = rest[o+1:]
	e := strings.IndexByte(rest, '"')
	if e < 0 {
		return ""
	}
	return rest[:e]
}

