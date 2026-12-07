package variantdiff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Public API of the variantdiff package. The cross-version diff core keeps its
// original internal identifiers (lower-case) so the large diff.go body is a pure
// package move; this file exposes the small, stable surface that callers use.
// Run and ConfigureIPSWGuard are declared in diff.go and guard.go respectively.

// Input configures the macOS N-1 to N dyld cache diff.
type Input = IPSWCrossVersionDiffInput

// Lead is the compact hypothesis emitted for later Gate-0 validation.
type Lead = LeadRef

// FunctionFingerprint is the symbol-level unit used to diff dyld cache images.
type FunctionFingerprint = IPSWFunctionFingerprint

// DefaultIPSWToolPath is the default ipsw executable name.
const DefaultIPSWToolPath = defaultIPSWToolPath

// RunIPSWCommand runs a guarded ipsw subcommand (RAM/concurrency capped).
func RunIPSWCommand(ctx context.Context, timeout time.Duration, toolPath string, args ...string) (string, error) {
	return runIPSWCommand(ctx, timeout, toolPath, args...)
}

// ParseFunctionFingerprints parses ipsw symbol/starts output into fingerprints.
func ParseFunctionFingerprints(image, output string) []FunctionFingerprint {
	return parseIPSWFunctionFingerprints(image, output)
}

// DisassembleFunction returns the disassembly text for one function in a cache.
func DisassembleFunction(ctx context.Context, toolPath, cachePath string, fn FunctionFingerprint, input Input) (string, error) {
	return disassembleIPSWFunction(ctx, toolPath, cachePath, fn, input)
}

// ExpandDyldImageList expands requested image paths into concrete cache candidates.
func ExpandDyldImageList(images []string) []string { return expandDyldImageList(images) }

// ExpandDyldImageCandidates expands a single image path into cache candidates.
func ExpandDyldImageCandidates(image string) []string { return expandDyldImageCandidates(image) }

// LookPathIPSW resolves the ipsw tool path.
func LookPathIPSW(tool string) (string, error) { return lookPathIPSW(tool) }

// TailString returns the trailing max bytes of s.
func TailString(s string, max int) string { return tailString(s, max) }

// DetectGuardPatterns returns the bounds/overflow guard patterns present in disasm.
func DetectGuardPatterns(disasm string) []string { return detectIPSWGuardPatterns(disasm) }

// WatchlistHash returns a short hash of the variant-diff improvement watchlists.
// Use it to invalidate cached diff results when APPLEWORM's guard/surface/codegen
// classifiers change.
func WatchlistHash() (string, error) { return watchlistHash() }

// ResolveDyldCachePaths resolves direct, staged, live-host, IPSW-extracted, or
// downloaded dyld cache inputs and returns the same input with concrete old/new
// cache paths populated. Callers that write sidecars use this before cache
// admission so provenance describes the bytes Run will read.
func ResolveDyldCachePaths(ctx context.Context, input Input, defaultWorkDir string) (Input, error) {
	resolved, _, err := resolveIPSWDyldCachePaths(ctx, input, defaultWorkDir)
	return resolved, err
}

// CompactDisasmSnippet truncates disassembly text to a bounded snippet.
func CompactDisasmSnippet(disasm string) string { return compactDisasmSnippet(disasm) }

// ParseStartAddresses parses ipsw --starts output into sorted function start vaddrs.
func ParseStartAddresses(output string) []uint64 { return parseIPSWStartAddresses(output) }

// CacheSetManifestHash returns a deterministic identity for a dyld shared cache
// SET: the main cache file plus every sibling subcache ("<base>.01",
// "<base>.02.dylddata", "<base>.03.dyldreadonly", ...) that ipsw reads as one
// unit. It hashes the sorted (name, size) manifest rather than the multi-gigabyte
// payload, so it is cheap enough to record on every diff while still changing
// whenever a subcache is added, dropped, truncated, or re-extracted at a
// different size.
//
// It exists because diff lead artifacts previously carried no identity for the
// caches they were derived from, so a consumer could not tell a fresh
// provenance-complete artifact from a stale one produced by a different (or
// truncated) staged cache tree. Returns an empty hash when the path is empty or
// unreadable so callers record "unresolved" instead of fabricating provenance.
func CacheSetManifestHash(cachePath string) (hash string, files int, totalBytes int64) {
	cachePath = strings.TrimSpace(cachePath)
	if cachePath == "" {
		return "", 0, 0
	}
	fi, err := os.Stat(cachePath)
	if err != nil || fi.IsDir() {
		return "", 0, 0
	}
	dir := filepath.Dir(cachePath)
	base := filepath.Base(cachePath)
	members := []string{fmt.Sprintf("%s\x00%d", base, fi.Size())}
	files = 1
	totalBytes = fi.Size()
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if name == base || !strings.HasPrefix(name, base+".") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			members = append(members, fmt.Sprintf("%s\x00%d", name, info.Size()))
			files++
			totalBytes += info.Size()
		}
	}
	sort.Strings(members)
	h := sha256.New()
	for _, m := range members {
		_, _ = h.Write([]byte(m))
		_, _ = h.Write([]byte("\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), files, totalBytes
}
