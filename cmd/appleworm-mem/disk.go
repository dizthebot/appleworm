package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type diskItem struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Bytes    int64  `json:"bytes"`
	Age      string `json:"age"`
	Reason   string `json:"reason"`
	Pruned   bool   `json:"pruned,omitempty"`
	Reapable bool   `json:"reapable"`

	mtime time.Time
}

type diskReport struct {
	Root        string     `json:"root"`
	FreeBytes   uint64     `json:"free_bytes"`
	TotalBytes  uint64     `json:"total_bytes"`
	Items       []diskItem `json:"items"`
	DryRun      bool       `json:"dry_run"`
	PrunedBytes int64      `json:"pruned_bytes"`
}

type diskOptions struct {
	Root            string
	Mode            string
	JSON            bool
	Execute         bool
	WorkAge         time.Duration
	CacheAge        time.Duration
	LogAge          time.Duration
	KeepWork        int
	MinFreeBytes    uint64
	TargetFreeBytes uint64
	IncludeHomeIPSW bool
	ExtraRoots      []string
	now             time.Time
}

func cmdDisk(args []string) {
	sub := "report"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	opts := defaultDiskOptions(sub)
	fs := flag.NewFlagSet("disk "+sub, flag.ExitOnError)
	fs.StringVar(&opts.Root, "root", opts.Root, "APPLEWORM root (default cwd)")
	fs.BoolVar(&opts.JSON, "json", false, "emit JSON")
	fs.BoolVar(&opts.Execute, "execute", false, "actually delete; prune defaults to dry-run")
	workHours := fs.Int("work-age-hours", int(opts.WorkAge.Hours()), "prune work dirs older than N hours")
	cacheDays := fs.Int("cache-age-days", int(opts.CacheAge.Hours()/24), "prune cache roots older than N days")
	logDays := fs.Int("log-age-days", int(opts.LogAge.Hours()/24), "prune logs older than N days")
	fs.IntVar(&opts.KeepWork, "keep-work", opts.KeepWork, "always keep N newest work dirs")
	minFreeGB := fs.Int("min-free-gb", int(opts.MinFreeBytes>>30), "pressure floor in GB")
	targetFreeGB := fs.Int("target-free-gb", int(opts.TargetFreeBytes>>30), "target free space in GB when pressure pruning")
	fs.BoolVar(&opts.IncludeHomeIPSW, "include-home-ipsw", false, "include ~/ipsw* cache roots as prune candidates")
	extraRoots := fs.String("extra-root", "", "comma-separated extra APPLEWORM-owned cache roots")
	_ = fs.Parse(args)
	opts.Mode = sub
	opts.WorkAge = time.Duration(*workHours) * time.Hour
	opts.CacheAge = time.Duration(*cacheDays) * 24 * time.Hour
	opts.LogAge = time.Duration(*logDays) * 24 * time.Hour
	opts.MinFreeBytes = uint64(*minFreeGB) << 30
	opts.TargetFreeBytes = uint64(*targetFreeGB) << 30
	opts.ExtraRoots = splitCSV(*extraRoots)
	if opts.now.IsZero() {
		opts.now = time.Now()
	}

	switch sub {
	case "report":
		report, err := buildDiskReport(opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "disk report:", err)
			os.Exit(1)
		}
		printDiskReport(report, opts.JSON)
	case "prune":
		report, err := pruneDisk(opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "disk prune:", err)
			os.Exit(1)
		}
		printDiskReport(report, opts.JSON)
	default:
		fmt.Fprintln(os.Stderr, "disk: expected report|prune")
		os.Exit(2)
	}
}

func defaultDiskOptions(mode string) diskOptions {
	root, _ := os.Getwd()
	return diskOptions{
		Root:            root,
		Mode:            mode,
		WorkAge:         72 * time.Hour,
		CacheAge:        21 * 24 * time.Hour,
		LogAge:          14 * 24 * time.Hour,
		KeepWork:        30,
		MinFreeBytes:    25 << 30,
		TargetFreeBytes: 40 << 30,
	}
}

func buildDiskReport(opts diskOptions) (diskReport, error) {
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return diskReport{}, err
	}
	opts.Root = root
	report := diskReport{Root: root, DryRun: opts.Mode == "prune" && !opts.Execute}
	report.FreeBytes, report.TotalBytes = diskFree(root)
	var items []diskItem
	items = append(items, scanWorkDirs(opts)...)
	items = append(items, scanLogFiles(opts)...)
	items = append(items, scanCacheRoots(opts)...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].Reapable != items[j].Reapable {
			return items[i].Reapable
		}
		if items[i].Bytes != items[j].Bytes {
			return items[i].Bytes > items[j].Bytes
		}
		return items[i].Path < items[j].Path
	})
	report.Items = items
	return report, nil
}

func pruneDisk(opts diskOptions) (diskReport, error) {
	report, err := buildDiskReport(opts)
	if err != nil {
		return report, err
	}
	pressure := report.FreeBytes < opts.MinFreeBytes
	target := opts.TargetFreeBytes
	if target < opts.MinFreeBytes {
		target = opts.MinFreeBytes
	}
	items := append([]diskItem(nil), report.Items...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].Reapable != items[j].Reapable {
			return items[i].Reapable
		}
		if pressure && items[i].Bytes != items[j].Bytes {
			return items[i].Bytes > items[j].Bytes
		}
		return items[i].mtime.Before(items[j].mtime)
	})
	report.Items = nil
	for _, item := range items {
		if !item.Reapable {
			report.Items = append(report.Items, item)
			continue
		}
		shouldPrune := true
		if pressure && report.FreeBytes+uint64(report.PrunedBytes) >= target {
			shouldPrune = false
		}
		if shouldPrune {
			item.Pruned = opts.Execute
			report.PrunedBytes += item.Bytes
			if opts.Execute {
				if err := removeDiskItem(item.Path); err != nil {
					return report, err
				}
			}
		}
		report.Items = append(report.Items, item)
	}
	if opts.Execute {
		report.FreeBytes, report.TotalBytes = diskFree(opts.Root)
	}
	return report, nil
}

func scanWorkDirs(opts diskOptions) []diskItem {
	work := filepath.Join(opts.Root, "work")
	entries, err := os.ReadDir(work)
	if err != nil {
		return nil
	}
	type candidate struct {
		path string
		info os.FileInfo
	}
	var dirs []candidate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if isManagedVariantWorkDir(e.Name()) || e.Name() == "dsc" || e.Name() == "ipsw" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		dirs = append(dirs, candidate{path: filepath.Join(work, e.Name()), info: info})
	}
	sort.Slice(dirs, func(i, j int) bool {
		return dirs[i].info.ModTime().After(dirs[j].info.ModTime())
	})
	var out []diskItem
	for i, d := range dirs {
		age := opts.now.Sub(d.info.ModTime())
		reapable := i >= opts.KeepWork && age >= opts.WorkAge
		out = append(out, diskItem{
			Path:     d.path,
			Kind:     "work-dir",
			Bytes:    pathSize(d.path),
			Age:      roundAge(age),
			Reason:   fmt.Sprintf("work dir age=%s keep_index=%d keep_work=%d", roundAge(age), i, opts.KeepWork),
			Reapable: reapable,
			mtime:    d.info.ModTime(),
		})
	}
	return out
}

func scanLogFiles(opts diskOptions) []diskItem {
	var out []diskItem
	for _, dir := range []string{filepath.Join(opts.Root, "logs")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".lock") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			age := opts.now.Sub(info.ModTime())
			reapable := age >= opts.LogAge && (strings.HasSuffix(e.Name(), ".prev") || strings.HasSuffix(e.Name(), ".log") || strings.HasSuffix(e.Name(), ".out") || strings.HasSuffix(e.Name(), ".err"))
			out = append(out, diskItem{
				Path:     filepath.Join(dir, e.Name()),
				Kind:     "log-file",
				Bytes:    info.Size(),
				Age:      roundAge(age),
				Reason:   fmt.Sprintf("log age=%s", roundAge(age)),
				Reapable: reapable,
				mtime:    info.ModTime(),
			})
		}
	}
	return out
}

func scanCacheRoots(opts diskOptions) []diskItem {
	var roots []string
	for _, p := range []string{
		filepath.Join(opts.Root, "work", "variant-diff", "ipsw-cross-version-diff"),
		filepath.Join(opts.Root, "work", "dsc"),
		filepath.Join(opts.Root, "work", "ipsw"),
	} {
		roots = append(roots, p)
	}
	roots = append(roots, opts.ExtraRoots...)
	if opts.IncludeHomeIPSW {
		if home, err := os.UserHomeDir(); err == nil {
			if matches, err := filepath.Glob(filepath.Join(home, "ipsw*")); err == nil {
				roots = append(roots, matches...)
			}
		}
	}
	var out []diskItem
	for _, root := range roots {
		root = expandHome(strings.TrimSpace(root))
		if root == "" {
			continue
		}
		if isManagedVariantAssetPath(opts.Root, root) {
			continue
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		age := opts.now.Sub(info.ModTime())
		reapable := age >= opts.CacheAge && (isInside(root, opts.Root) || opts.IncludeHomeIPSW || containsPath(opts.ExtraRoots, root))
		out = append(out, diskItem{
			Path:     root,
			Kind:     "cache-root",
			Bytes:    pathSize(root),
			Age:      roundAge(age),
			Reason:   fmt.Sprintf("cache age=%s", roundAge(age)),
			Reapable: reapable,
			mtime:    info.ModTime(),
		})
	}
	return out
}

func isManagedVariantWorkDir(name string) bool {
	switch name {
	case "variant-diff", "variant-diff-ios", "variant-diff-ipados",
		"variant-kernel", "variant-kernel-ios", "variant-kernel-ipados":
		return true
	default:
		return false
	}
}

func isManagedVariantAssetPath(root, path string) bool {
	absRoot, err1 := filepath.Abs(root)
	absPath, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return false
	}
	work := filepath.Join(absRoot, "work")
	rel, err := filepath.Rel(work, absPath)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return false
	}
	first := strings.Split(filepath.ToSlash(rel), "/")[0]
	return isManagedVariantWorkDir(first)
}

func printDiskReport(report diskReport, jsonOut bool) {
	if jsonOut {
		b, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Printf("disk: root=%s free=%s total=%s dry_run=%t prunable=%s\n", report.Root, humanBytes(int64(report.FreeBytes)), humanBytes(int64(report.TotalBytes)), report.DryRun, humanBytes(report.PrunedBytes))
	for _, item := range report.Items {
		mark := "-"
		if item.Reapable {
			mark = "P"
		}
		if item.Pruned {
			mark = "X"
		}
		fmt.Printf("%s %-10s %8s age=%-6s %s\n", mark, item.Kind, humanBytes(item.Bytes), item.Age, item.Path)
	}
}

func diskFree(path string) (free, total uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	return uint64(st.Bavail) * uint64(st.Bsize), uint64(st.Blocks) * uint64(st.Bsize)
}

func pathSize(path string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func removeDiskItem(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return os.RemoveAll(path)
	}
	return os.Remove(path)
}

func roundAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func humanBytes(n int64) string {
	const unit = int64(1024)
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := unit, 0
	for n/div >= unit && exp < 4 {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	return path
}

func isInside(path, root string) bool {
	absPath, err1 := filepath.Abs(path)
	absRoot, err2 := filepath.Abs(root)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func containsPath(list []string, path string) bool {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, item := range list {
		absItem, err := filepath.Abs(expandHome(item))
		if err == nil && absItem == absPath {
			return true
		}
	}
	return false
}
