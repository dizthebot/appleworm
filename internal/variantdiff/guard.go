package variantdiff

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ipswGuardConfig tunes the in-daemon guard wrapped around every `ipsw` exec.
// Memory, not CPU, governs concurrency here: a single dyld_shared_cache pass has
// hit ~49 GB RSS on a 32 GB host, driving the VM compressor segment limit to
// 100%, livelocking the box and triggering a watchdog-timeout kernel panic.
type ipswGuardConfig struct {
	MaxConcurrent int           // max ipsw processes at once (<=0 => 1)
	MinFreeKB     int64         // refuse to launch below this free RAM (<=0 => no gate)
	MaxRSSKB      int64         // SIGKILL a child above this RSS (<=0 => no cap)
	MaxOutput     int           // cap captured stdout+stderr bytes (<=0 => unbounded)
	PollEvery     time.Duration // RSS + preflight poll cadence (<=0 => 3s)
}

type ipswGuard struct {
	cfg           ipswGuardConfig
	sem           chan struct{}
	freeKB        func() int64        // injectable for tests
	rssKB         func(pid int) int64 // injectable for tests
	hardMaxRuntime_ time.Duration     // test override; zero means default
}

// defaultIPSWHardMaxRuntime is the absolute wall-time ceiling for any ipsw
// subcommand launched through ipswGuard. It exists because the 27.2 beta diff
// observed cmd.Wait blocked for >1h even though the caller's context carried a
// 30s deadline; a context-propagation pathology or a stuck grandchild could
// otherwise stall the whole diff pipeline.
var defaultIPSWHardMaxRuntime = 30 * time.Minute

func (g *ipswGuard) hardMaxRuntime() time.Duration {
	if g.hardMaxRuntime_ > 0 {
		return g.hardMaxRuntime_
	}
	return defaultIPSWHardMaxRuntime
}

func newIPSWGuard(cfg ipswGuardConfig) *ipswGuard {
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 1
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = 3 * time.Second
	}
	return &ipswGuard{
		cfg:           cfg,
		sem:           make(chan struct{}, cfg.MaxConcurrent),
		freeKB:        systemFreeKB,
		rssKB:         processRSSKB,
		hardMaxRuntime_: 0,
	}
}

// acquire waits for free RAM >= MinFreeKB (preflight: do not pile a new heavy
// ipsw onto an already-tight system), then takes a concurrency slot. Returns
// ctx.Err() if the context is cancelled while waiting.
func (g *ipswGuard) acquire(ctx context.Context) error {
	return g.acquireSem(ctx, g.sem)
}

// acquireSem is acquire against an explicit concurrency semaphore. The free-RAM
// preflight is identical; only the slot pool differs (see the disassembly lane).
func (g *ipswGuard) acquireSem(ctx context.Context, sem chan struct{}) error {
	for g.cfg.MinFreeKB > 0 && g.freeKB() < g.cfg.MinFreeKB {
		t := time.NewTimer(g.cfg.PollEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *ipswGuard) release() { g.releaseSem(g.sem) }

func (g *ipswGuard) releaseSem(sem chan struct{}) {
	select {
	case <-sem:
	default:
	}
}

// run executes cmd with bounded output and a per-process RSS-cap kill. It does
// NOT acquire a slot; callers wrap run with acquire/release.
func (g *ipswGuard) run(ctx context.Context, cmd *exec.Cmd) (string, error) {
	out := &capWriter{limit: g.cfg.MaxOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	// ipsw may fork helpers which inherit the output pipe. CommandContext only
	// kills the direct child, so Wait can remain blocked until a surviving helper
	// exits even though the operation deadline has fired. Give every invocation a
	// private process group so every cancellation path reaps the whole tree, set
	// WaitDelay so os/exec closes the stdout/stderr pipes after the process exits,
	// and override Cancel so the context/WaitDelay escalation kills the whole tree
	// instead of just the direct child (observed on the 27.2 beta cache: a hung
	// helper left cmd.Wait blocked forever, serializing the entire diff behind the
	// single ipsw concurrency slot).
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return "", err
	}

	// Safety net: even if the caller's context deadline is very long or its Done
	// channel stalls, never let an ipsw subcommand run unbounded. The hard timer
	// caps wall time and SIGKILLs the process group; it is independent of ctx so
	// a pathology in context propagation cannot defeat it.
	hardDeadline := time.Now().Add(g.hardMaxRuntime())
	if d, ok := ctx.Deadline(); ok && d.Before(hardDeadline) {
		// Context has a tighter deadline: give the normal cancellation path a short
		// grace period to reap the group before the hard timer fires.
		hardDeadline = d.Add(15 * time.Second)
	}
	hardTimer := time.NewTimer(time.Until(hardDeadline))
	defer hardTimer.Stop()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			killProcessGroup(cmd)
		case <-hardTimer.C:
			killProcessGroup(cmd)
		case <-done:
		}
	}()
	killedRSS := make(chan int64, 1)
	if g.cfg.MaxRSSKB > 0 {
		go g.watchRSS(cmd, done, killedRSS)
	}
	err := cmd.Wait()
	close(done)

	text := out.String()
	if out.truncated {
		text += fmt.Sprintf("\n...[ipsw output truncated at %d bytes]...", g.cfg.MaxOutput)
	}
	select {
	case rss := <-killedRSS:
		return text, fmt.Errorf("ipsw killed: RSS %d KB exceeded cap %d KB", rss, g.cfg.MaxRSSKB)
	default:
	}
	// A cap hit must be an ERROR, not a marker appended to the text. Every caller
	// treats (text, nil) as a complete collection, so signalling truncation only in
	// prose lets a partial symbol/string census be diffed as if it were whole - which
	// is how a still-present literal becomes an "absent from <old build>" claim.
	// Latent while MaxOutput is 256 MB; live the moment ConfigureIPSWGuard lowers it.
	if out.truncated && err == nil {
		return text, fmt.Errorf("ipsw output truncated at %d bytes: refusing to parse a partial result", g.cfg.MaxOutput)
	}
	return text, err
}

func (g *ipswGuard) watchRSS(cmd *exec.Cmd, done <-chan struct{}, killed chan<- int64) {
	t := time.NewTicker(g.cfg.PollEvery)
	defer t.Stop()
	pid := cmd.Process.Pid
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if rss := g.rssKB(pid); rss > g.cfg.MaxRSSKB {
				select {
				case killed <- rss:
				default:
				}
				killProcessGroup(cmd)
				return
			}
		}
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

// capWriter buffers up to limit bytes and drops the rest, so a runaway ipsw that
// emits hundreds of MB of symbol text cannot blow up the Go heap. It always
// reports a full write so the child never blocks on a full pipe.
type capWriter struct {
	buf       []byte
	limit     int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		w.buf = append(w.buf, p...)
		return len(p), nil
	}
	if room := w.limit - len(w.buf); room > 0 {
		if room >= len(p) {
			w.buf = append(w.buf, p...)
		} else {
			w.buf = append(w.buf, p[:room]...)
			w.truncated = true
		}
	} else {
		w.truncated = true
	}
	return len(p), nil
}

func (w *capWriter) String() string { return string(w.buf) }

// systemFreeKB returns approximate AVAILABLE physical RAM in KB. macOS keeps most
// RAM in reclaimable caches, so free pages alone badly understate what can be
// allocated; available ~= free + inactive + speculative + purgeable.
//
// Source of truth is vm_stat (host_statistics), NOT the per-stat sysctls: on some
// shipping builds (e.g. macOS 26.5.1 / 25F80) `vm.page_inactive_count` is an
// UNKNOWN OID, so the old all-sysctl path silently dropped the largest reclaimable
// pool (inactive) and under-reported available RAM by ~7 GB — which wedged the
// ipsw preflight forever at a 10 GB gate it could never satisfy. Only used for the
// preflight gate, so an approximation is fine; on any read failure return a huge
// value so preflight never wedges the daemon (fail open).
func systemFreeKB() int64 {
	if out, err := exec.Command("vm_stat").Output(); err == nil {
		var pageSize, free, inactive, spec, purge int64
		for _, ln := range strings.Split(string(out), "\n") {
			if strings.Contains(ln, "page size of") {
				for _, f := range strings.Fields(ln) {
					if n, e := strconv.ParseInt(f, 10, 64); e == nil {
						pageSize = n
					}
				}
				continue
			}
			parts := strings.SplitN(ln, ":", 2)
			if len(parts) != 2 {
				continue
			}
			n, e := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(parts[1]), "."), 10, 64)
			if e != nil {
				continue
			}
			switch strings.TrimSpace(parts[0]) {
			case "Pages free":
				free = n
			case "Pages inactive":
				inactive = n
			case "Pages speculative":
				spec = n
			case "Pages purgeable":
				purge = n
			}
		}
		if pageSize > 0 {
			return (free + inactive + spec + purge) * pageSize / 1024
		}
	}
	// Fallback: the per-stat sysctl path (under-reports inactive where that OID is
	// missing, but better than nothing); fail open on error so preflight never wedges.
	pageSize, err1 := unix.SysctlUint32("hw.pagesize")
	freePages, err2 := unix.SysctlUint32("vm.page_free_count")
	if err1 != nil || err2 != nil || pageSize == 0 {
		return 1 << 62
	}
	spec, _ := unix.SysctlUint32("vm.page_speculative_count")
	inactive, _ := unix.SysctlUint32("vm.page_inactive_count")
	purgeable, _ := unix.SysctlUint32("vm.page_purgeable_count")
	avail := int64(freePages) + int64(spec) + int64(inactive) + int64(purgeable)
	return avail * int64(pageSize) / 1024
}

// processRSSKB returns the RSS of pid in KB via ps, or 0 if it cannot be read
// (0 => below any positive cap, i.e. the kill decision fails open).
func processRSSKB(pid int) int64 {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// ipswG is the process-wide guard. Defaults are tuned for a 32 GB host: at most
// one ipsw at a time, refuse to launch below 10 GB free, SIGKILL a child past
// 24 GB RSS (catches the 49 GB runaway, allows ~20 GB legit passes), cap output
// at 256 MB. ConfigureIPSWGuard can override these from daemon config.
var ipswG = newIPSWGuard(ipswGuardConfig{
	MaxConcurrent: 1,
	MinFreeKB:     10 << 20,
	MaxRSSKB:      24 << 20,
	MaxOutput:     256 << 20,
})

// ConfigureIPSWGuard overrides the default guard limits at daemon startup. Zero
// or negative arguments keep the built-in default for that field.
func ConfigureIPSWGuard(maxConcurrent int, minFreeGB, maxRSSGB float64, maxOutputMB int) {
	cfg := ipswG.cfg
	if maxConcurrent > 0 {
		cfg.MaxConcurrent = maxConcurrent
	}
	if minFreeGB > 0 {
		cfg.MinFreeKB = int64(minFreeGB * (1 << 20))
	}
	if maxRSSGB > 0 {
		cfg.MaxRSSKB = int64(maxRSSGB * (1 << 20))
	}
	if maxOutputMB > 0 {
		cfg.MaxOutput = maxOutputMB << 20
	}
	ipswG = newIPSWGuard(cfg)
}
