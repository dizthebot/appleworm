package labresources

import (
	"regexp"
	"strings"
)

// appleBuildRE is the bare Apple build identity: two-digit major, one letter,
// build number, optional beta suffix letter (24G90, 25F84, 26B118, 26A5425a).
var appleBuildRE = regexp.MustCompile(`^[0-9]{2}[A-Z][0-9]{1,5}[a-z]?$`)

// appleVersionRE is a dotted-numeric macOS version (27.2, 26.7.2, 15.8.2.1).
var appleVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

// appleVersionBuildRE splits "<version><sep><build>" where sep is "/", "_",
// whitespace, or a parenthesised build ("27.2 (26B118)").
var appleVersionBuildRE = regexp.MustCompile(`^([0-9.]+)(?:\s*[/_]\s*|\s+)([0-9A-Za-z]+)$|^([0-9.]+)\s*\(\s*([0-9A-Za-z]+)\s*\)$`)

// CanonicalAppleBuild is the single parser for Apple build identity in typed
// lab-base fields. It returns the bare build and, when the input embedded one,
// the macOS version. ok=false means the input is not a recognised spelling and
// must be left untouched so it stays visibly malformed; nothing is guessed.
func CanonicalAppleBuild(raw string) (build, version string, ok bool) {
	s := strings.TrimSpace(raw)
	if appleBuildRE.MatchString(s) {
		return s, "", true
	}
	m := appleVersionBuildRE.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	v, b := m[1], m[2]
	if v == "" {
		v, b = m[3], m[4]
	}
	if !appleVersionRE.MatchString(v) || !appleBuildRE.MatchString(b) {
		return "", "", false
	}
	return b, v, true
}

// NormalizeAppleBuild returns the canonical bare build for any accepted
// spelling, or the trimmed input unchanged when it is not recognised.
func NormalizeAppleBuild(raw string) string {
	if b, _, ok := CanonicalAppleBuild(raw); ok {
		return b
	}
	return strings.TrimSpace(raw)
}
