package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// Host image inventory: the derived replacement for growing appleCVEComponentMacOSImages by hand.
//
// An advisory row names a COMPONENT ("CoreStorage", "configd", "Core Image"); the variant-diff
// pipeline needs a concrete target image. Instead of adding a switch case per component, the
// refresh entry point (`apple-cves refresh-inventory`) enumerates what this host's OS build
// actually ships -- kext bundle ids from the boot kernel collection, dyld-shared-cache install
// names, and on-disk Mach-O executables -- into a gitignored file keyed by host build. The mapper
// only READS that file. It never enumerates (yield-plan runs under a 30 s budget), and a missing
// or stale-build file maps nothing, which is the pre-inventory behaviour.

const appleCVEHostInventoryFileName = "apple_cve_host_inventory.json"

type appleCVEInventoryKext struct {
	BundleID string `json:"bundle_id"`
	// Names are the bundle basename(s) a component can equal: the .kext directory name and the
	// last bundle-id component.
	Names []string `json:"names"`
}

// appleCVEHostInventorySchema is bumped whenever the file's meaning changes; a mismatch loads as nil.
const appleCVEHostInventorySchema = 2

type appleCVEHostInventory struct {
	Schema      int    `json:"schema"`
	Build       string `json:"build"`
	Version     string `json:"version,omitempty"`
	GeneratedAt string `json:"generated_at,omitempty"`
	// Kexts is the boot kernel collection only: the sole MAPPABLE kext set (diffable via kernelcache pairs).
	Kexts []appleCVEInventoryKext `json:"kexts"`
	// AllKextNames covers every bundle under /System/Library/Extensions; veto-only.
	AllKextNames []string `json:"all_kext_names"`
	// AppNames are system .app basenames; veto-only, never mapped.
	AppNames []string `json:"app_names"`
	DSC      []string `json:"dsc_install_names"`
	OnDisk   []string `json:"on_disk_executables"`
}

// Test hooks. appleCVEEnumerateHostInventory is only ever reached from the refresh entry point.
var (
	appleCVEHostInventoryPath = func() string {
		if p := strings.TrimSpace(os.Getenv("APPLEWORM_CVE_HOST_INVENTORY")); p != "" {
			return p
		}
		return filepath.Join("data", "intel", appleCVEHostInventoryFileName)
	}
	appleCVEEnumerateHostInventory = enumerateAppleCVEHostInventory
)

// ---- read side (hot path: file read only) ----

var (
	appleCVEHostInventoryCacheMu sync.Mutex
	appleCVEHostInventoryCache   struct {
		path    string
		modTime time.Time
		size    int64
		inv     *appleCVEHostInventory
	}
)

// loadAppleCVEHostInventory returns the cached inventory only when it was built on the current
// host OS build; otherwise nil.
func loadAppleCVEHostInventory() *appleCVEHostInventory {
	path := appleCVEHostInventoryPath()
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return nil
	}
	appleCVEHostInventoryCacheMu.Lock()
	c := &appleCVEHostInventoryCache
	var inv *appleCVEHostInventory
	if c.inv != nil && c.path == path && c.modTime.Equal(st.ModTime()) && c.size == st.Size() {
		inv = c.inv
	}
	appleCVEHostInventoryCacheMu.Unlock()
	if inv == nil {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		inv = &appleCVEHostInventory{}
		if json.Unmarshal(raw, inv) != nil {
			return nil
		}
		appleCVEHostInventoryCacheMu.Lock()
		c.path, c.modTime, c.size, c.inv = path, st.ModTime(), st.Size(), inv
		appleCVEHostInventoryCacheMu.Unlock()
	}
	hostBuild := strings.TrimSpace(hostOSForYieldNext().Build)
	if inv.Schema != appleCVEHostInventorySchema || hostBuild == "" || !strings.EqualFold(strings.TrimSpace(inv.Build), hostBuild) {
		return nil
	}
	return inv
}

func appleCVEInventoryNormalize(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '_', '.':
			return -1
		}
		return r
	}, strings.ToLower(strings.TrimSpace(s)))
}

var appleCVEInventoryNumericSuffix = regexp.MustCompile(`(\.[0-9]+)+$`)

// appleCVEInventoryPathNames returns the names an install path can be called by: the base name
// with its extension removed, and for dylibs also without version suffixes and a leading "lib".
func appleCVEInventoryPathNames(p string) []string {
	base := filepath.Base(strings.TrimSpace(p))
	for _, ext := range []string{".kext", ".framework", ".app", ".bundle"} {
		base = strings.TrimSuffix(base, ext)
	}
	if !strings.HasSuffix(base, ".dylib") {
		return []string{base}
	}
	base = strings.TrimSuffix(base, ".dylib")
	base = appleCVEInventoryNumericSuffix.ReplaceAllString(base, "")
	names := []string{base}
	if strings.HasPrefix(base, "lib") && len(base) > 3 {
		names = append(names, strings.TrimPrefix(base, "lib"))
	}
	return names
}

// appleCVEInventoryNameMatches is exact equality after normalization; never substring.
func appleCVEInventoryNameMatches(component, installPath string) bool {
	want := appleCVEInventoryNormalize(component)
	if want == "" {
		return false
	}
	for _, n := range appleCVEInventoryPathNames(installPath) {
		if appleCVEInventoryNormalize(n) == want {
			return true
		}
	}
	return false
}

// appleCVEInventoryImageIdentity collapses a framework and its own versioned binary
// (Foo.framework/Foo vs Foo.framework/Versions/A/Foo) to one image.
func appleCVEInventoryImageIdentity(p string) string {
	parts := strings.Split(filepath.Clean(p), "/")
	out := parts[:0:0]
	for i := 0; i < len(parts); i++ {
		if parts[i] == "Versions" && i+1 < len(parts)-1 {
			i++
			continue
		}
		out = append(out, parts[i])
	}
	return strings.Join(out, "/")
}

// appleCVEInventoryTargets matches component against the inventory. Kernel-class rows accept only
// kexts; every other row accepts only userspace images. Ambiguity (more than one distinct image)
// returns nil so the LLM mapping lane decides.
func appleCVEInventoryTargets(inv *appleCVEHostInventory, component, vulnClass string) []string {
	if inv == nil {
		return nil
	}
	want := appleCVEInventoryNormalize(component)
	if want == "" {
		return nil
	}
	for _, n := range inv.AppNames {
		if appleCVEInventoryNormalize(n) == want {
			return nil
		}
	}
	if intelligence.AppleCVEKernelVulnClass(vulnClass) {
		var ids []string
		for _, k := range inv.Kexts {
			for _, n := range k.Names {
				if appleCVEInventoryNormalize(n) == want {
					ids = append(ids, k.BundleID)
					break
				}
			}
		}
		ids = uniqueNonEmptyStrings(ids)
		if len(ids) != 1 {
			return nil
		}
		return ids
	}
	// Veto: a component named like a kext (kernel-panic class of bug) or a system app is never
	// resolved to a same-named userspace image.
	for _, n := range inv.AllKextNames {
		if appleCVEInventoryNormalize(n) == want {
			return nil
		}
	}
	byIdentity := map[string]string{}
	for _, list := range [][]string{inv.DSC, inv.OnDisk} {
		for _, p := range list {
			if !appleCVEInventoryNameMatches(component, p) {
				continue
			}
			id := appleCVEInventoryImageIdentity(p)
			// Prefer the unversioned install name when both spellings are present.
			if cur, ok := byIdentity[id]; !ok || len(p) < len(cur) {
				byIdentity[id] = p
			}
		}
	}
	if len(byIdentity) != 1 {
		return nil
	}
	for _, p := range byIdentity {
		return []string{p}
	}
	return nil
}

// appleCVEComponentTargetsForRow is the row-aware mapper: the hand table first, the host
// inventory only when the table returns nothing. The second result is the inventory build when
// (and only when) the images were inventory-derived.
func appleCVEComponentTargetsForRow(row intelligence.AppleCVEMatrixRow) ([]string, string) {
	if images := appleCVEComponentMacOSImages(row.Component); len(images) > 0 {
		return images, ""
	}
	inv := loadAppleCVEHostInventory()
	if images := appleCVEInventoryTargets(inv, row.Component, row.VulnClass); len(images) > 0 {
		return images, inv.Build
	}
	return nil, ""
}

// ---- write side (explicit refresh only) ----

var appleCVEFilesetEntry = regexp.MustCompile(`LC_FILESET_ENTRY.*\bentry:(\S+)`)
var appleCVEDSCLine = regexp.MustCompile(`^\s*[0-9]+:\s+\([^)]*\)\s+(/\S.*?)\s*$`)

// Userspace roots, top level only (the full tree is the DSC's job).
var appleCVEInventoryOnDiskRoots = []string{
	"/usr/libexec", "/usr/sbin", "/usr/bin", "/bin", "/sbin", "/usr/lib", "/System/Library/CoreServices",
}

func enumerateAppleCVEHostInventory(build, version string) (*appleCVEHostInventory, error) {
	inv := &appleCVEHostInventory{Schema: appleCVEHostInventorySchema, Build: build, Version: version, GeneratedAt: time.Now().UTC().Format(time.RFC3339)}
	var err error
	if inv.Kexts, err = enumerateAppleCVEInventoryKexts(); err != nil {
		return nil, fmt.Errorf("kexts: %w", err)
	}
	if inv.DSC, err = enumerateAppleCVEInventoryDSC(); err != nil {
		return nil, fmt.Errorf("dyld shared cache: %w", err)
	}
	inv.OnDisk = enumerateAppleCVEInventoryOnDisk()
	inv.AllKextNames = enumerateAppleCVEInventoryAllKextNames()
	inv.AppNames = enumerateAppleCVEInventoryAppNames()
	return inv, nil
}

func enumerateAppleCVEInventoryKexts() ([]appleCVEInventoryKext, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/kmutil", "inspect", "--show-fileset-entries", "--no-header").Output()
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if m := appleCVEFilesetEntry.FindStringSubmatch(sc.Text()); m != nil {
			ids[m[1]] = true
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no fileset entries in kmutil inspect output")
	}
	// Bundle basenames from the on-disk extension bundles, keyed by bundle id.
	dirNames := map[string][]string{}
	for _, pattern := range []string{
		"/System/Library/Extensions/*.kext",
		"/System/Library/Extensions/*.kext/Contents/PlugIns/*.kext",
	} {
		matches, _ := filepath.Glob(pattern)
		for _, kextDir := range matches {
			id := appleCVEBundleIdentifier(filepath.Join(kextDir, "Contents", "Info.plist"))
			if id != "" && ids[id] {
				dirNames[id] = append(dirNames[id], strings.TrimSuffix(filepath.Base(kextDir), ".kext"))
			}
		}
	}
	var kexts []appleCVEInventoryKext
	for id := range ids {
		names := append([]string{id[strings.LastIndex(id, ".")+1:]}, dirNames[id]...)
		kexts = append(kexts, appleCVEInventoryKext{BundleID: id, Names: uniqueNonEmptyStrings(names)})
	}
	sort.Slice(kexts, func(i, j int) bool { return kexts[i].BundleID < kexts[j].BundleID })
	return kexts, nil
}

func enumerateAppleCVEInventoryDSC() ([]string, error) {
	var cache string
	for _, c := range []string{
		"/System/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
		"/System/Library/dyld/dyld_shared_cache_arm64e",
	} {
		if _, err := os.Stat(c); err == nil {
			cache = c
			break
		}
	}
	if cache == "" {
		return nil, fmt.Errorf("no dyld_shared_cache_arm64e on this host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	ipsw := "ipsw"
	if _, err := os.Stat("/opt/homebrew/bin/ipsw"); err == nil {
		ipsw = "/opt/homebrew/bin/ipsw"
	}
	out, err := exec.CommandContext(ctx, ipsw, "dsc", "info", "--dylibs", cache).Output()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if m := appleCVEDSCLine.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("ipsw dsc info listed no images")
	}
	names = uniqueNonEmptyStrings(names)
	sort.Strings(names)
	return names, nil
}

func enumerateAppleCVEInventoryOnDisk() []string {
	type devIno struct{ dev, ino uint64 }
	seen := map[devIno]bool{}
	var out []string
	for _, root := range appleCVEInventoryOnDiskRoots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(root, e.Name())
			st, err := os.Lstat(p)
			if err != nil || !st.Mode().IsRegular() || !appleCVETargetStandaloneMachOOnHost(p) {
				continue
			}
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				k := devIno{uint64(sys.Dev), sys.Ino}
				if seen[k] {
					continue // hard link of an image already listed
				}
				seen[k] = true
			}
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// refreshAppleCVEHostInventory enumerates the host and writes the inventory atomically.
func refreshAppleCVEHostInventory(outPath string) (*appleCVEHostInventory, error) {
	host := hostOSForYieldNext()
	build := strings.TrimSpace(host.Build)
	if build == "" {
		return nil, fmt.Errorf("cannot determine host OS build")
	}
	inv, err := appleCVEEnumerateHostInventory(build, strings.TrimSpace(host.Version))
	if err != nil {
		return nil, err
	}
	if outPath == "" {
		outPath = appleCVEHostInventoryPath()
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, outPath); err != nil {
		return nil, err
	}
	return inv, nil
}

// appleCVEComponentImagesOnly is the row-aware image list for callers that do not need provenance.
func appleCVEComponentImagesOnly(row intelligence.AppleCVEMatrixRow) []string {
	images, _ := appleCVEComponentTargetsForRow(row)
	return images
}

func enumerateAppleCVEInventoryAllKextNames() []string {
	var names []string
	for _, pattern := range []string{
		"/System/Library/Extensions/*.kext",
		"/System/Library/Extensions/*.kext/Contents/PlugIns/*.kext",
	} {
		matches, _ := filepath.Glob(pattern)
		for _, kextDir := range matches {
			names = append(names, strings.TrimSuffix(filepath.Base(kextDir), ".kext"))
			if id := appleCVEBundleIdentifier(filepath.Join(kextDir, "Contents", "Info.plist")); id != "" {
				names = append(names, id[strings.LastIndex(id, ".")+1:])
			}
		}
	}
	names = uniqueNonEmptyStrings(names)
	sort.Strings(names)
	return names
}

// System app roots only; /Applications holds host-specific third-party apps.
var appleCVEInventoryAppRoots = []string{
	"/System/Applications", "/System/Applications/Utilities", "/System/Library/CoreServices",
	"/System/Library/CoreServices/Applications", "/System/Cryptexes/App/System/Applications",
}

func enumerateAppleCVEInventoryAppNames() []string {
	var names []string
	for _, root := range appleCVEInventoryAppRoots {
		entries, _ := os.ReadDir(root)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".app") {
				names = append(names, strings.TrimSuffix(e.Name(), ".app"))
			}
		}
	}
	names = uniqueNonEmptyStrings(names)
	sort.Strings(names)
	return names
}

// refreshAppleCVEHostInventoryIfStale skips enumeration when the file at outPath already loads
// for the current schema and host build.
func refreshAppleCVEHostInventoryIfStale(outPath string) (*appleCVEHostInventory, bool, error) {
	if outPath == "" {
		outPath = appleCVEHostInventoryPath()
	}
	prev := appleCVEHostInventoryPath
	appleCVEHostInventoryPath = func() string { return outPath }
	inv := loadAppleCVEHostInventory()
	appleCVEHostInventoryPath = prev
	if inv != nil {
		return inv, true, nil
	}
	inv, err := refreshAppleCVEHostInventory(outPath)
	return inv, false, err
}
