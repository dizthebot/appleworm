package learning

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Lead leasing: with several hunt cycles running concurrently, two workers reading the same recall
// will brainstorm the SAME top lead and do redundant work (and collide on work/ scratch + the verify
// target). A lease is a cross-process claim on a lead key so workers spread across distinct leads.
type leaseRec struct {
	Worker string `json:"worker"`
	Unix   int64  `json:"unix"`
	TTL    int64  `json:"ttl"`
}

func leasesFile() string { return dataPath("leases.json") }
func leasesLock() string { return dataPath("leases.lock") }

// withLeaseLock holds an exclusive cross-process flock for the read-modify-write, so concurrent
// appleworm-mem invocations (parallel cycles) cannot both see a key as free and both claim it.
func withLeaseLock(fn func()) bool {
	return withStoreFileLock(leasesLock(), func() error {
		fn()
		return nil
	}) == nil
}

func readLeases() map[string]leaseRec {
	m := map[string]leaseRec{}
	b, err := os.ReadFile(leasesFile())
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func writeLeases(m map[string]leaseRec) {
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = atomicWriteFile(leasesFile(), b, 0o644)
}

// ActiveLease reports whether key is currently held by any worker. It also
// garbage-collects expired rows so queue scoring observes the same lease view
// as LeaseLead.
func ActiveLease(key string) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	active := false
	if !withLeaseLock(func() {
		m := readLeases()
		now := time.Now().Unix()
		changed := false
		for k, r := range m {
			if now >= r.Unix+r.TTL {
				delete(m, k)
				changed = true
				continue
			}
			if k == key {
				active = true
			}
		}
		if changed {
			writeLeases(m)
		}
	}) {
		return true
	}
	return active
}

// LeaseLead grants lead `key` to `worker` for ttlSec if it is free, expired, or already held by the
// same worker; returns false if another worker holds an unexpired lease. Cross-process safe.
func LeaseLead(key, worker string, ttlSec int64) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return true
	}
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	granted := false
	if !withLeaseLock(func() {
		m := readLeases()
		now := time.Now().Unix()
		for k, r := range m { // gc expired leases
			if now >= r.Unix+r.TTL {
				delete(m, k)
			}
		}
		if r, ok := m[key]; ok && r.Worker != worker {
			return // held by another worker, still valid
		}
		m[key] = leaseRec{Worker: worker, Unix: now, TTL: ttlSec}
		writeLeases(m)
		granted = true
	}) {
		return false
	}
	return granted
}

// ReleaseLead frees a lead key (e.g. when a cycle finishes or walls it).
func ReleaseLead(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	if !withLeaseLock(func() {
		m := readLeases()
		delete(m, key)
		writeLeases(m)
	}) {
		return
	}
}

// ReleaseWorker frees ALL leads held by a worker — called when a cycle process exits so a cycle that
// died (or forgot to release) does not pin its leads for the full TTL and starve other workers.
func ReleaseWorker(worker string) {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return
	}
	if !withLeaseLock(func() {
		m := readLeases()
		for k, r := range m {
			if r.Worker == worker {
				delete(m, k)
			}
		}
		writeLeases(m)
	}) {
		return
	}
}

// RenewWorker extends every UNEXPIRED lease held by worker to now+ttlSec (never shortening a longer
// grant) and returns how many it renewed. A hunter cycle may run up to APPLEWORM_CYCLE_TIMEOUT_MS (4h)
// while its leases are granted for 1800s, so without renewal a long cycle -- typically the deep VM /
// artifact run -- silently loses exclusivity mid-run and a second worker leases the same lead (live
// 2026-12-13: cycle-5's SceneKit lease expired at 30m while it ran 37.6m; cycle-19 re-leased the lead
// 28s later and both drove the same target). An expired lease is NOT resurrected: another worker may
// already hold the key, so renewal must run well inside the TTL.
func RenewWorker(worker string, ttlSec int64) int {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return 0
	}
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	renewed := 0
	if !withLeaseLock(func() {
		m := readLeases()
		now := time.Now().Unix()
		changed := false
		for k, r := range m {
			if now >= r.Unix+r.TTL {
				delete(m, k)
				changed = true
				continue
			}
			if r.Worker != worker {
				continue
			}
			r.Unix = now
			if ttlSec > r.TTL {
				r.TTL = ttlSec
			}
			m[k] = r
			renewed++
			changed = true
		}
		if changed {
			writeLeases(m)
		}
	}) {
		return 0
	}
	return renewed
}

// WorkerLeaseKeys returns the keys of every unexpired lease held by worker.
func WorkerLeaseKeys(worker string) []string {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return nil
	}
	var out []string
	withLeaseLock(func() {
		now := time.Now().Unix()
		for k, r := range readLeases() {
			if r.Worker == worker && now < r.Unix+r.TTL {
				out = append(out, k)
			}
		}
	})
	return out
}

// ReleasePrefix frees all leads whose keys begin with prefix. It is intended for
// startup cleanup after a singleton runner restart; use a narrow namespace such
// as "yield:" so unrelated manual/escalation leases are preserved.
func ReleasePrefix(prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return
	}
	if !withLeaseLock(func() {
		m := readLeases()
		changed := false
		for k := range m {
			if strings.HasPrefix(k, prefix) {
				delete(m, k)
				changed = true
			}
		}
		if changed {
			writeLeases(m)
		}
	}) {
		return
	}
}

// LeaseHeldBy reports whether worker currently holds an unexpired lease on key.
func LeaseHeldBy(key, worker string) bool {
	key = strings.TrimSpace(key)
	worker = strings.TrimSpace(worker)
	if key == "" || worker == "" {
		return false
	}
	r, ok := readLeases()[key]
	return ok && r.Worker == worker && time.Now().Unix() < r.Unix+r.TTL
}

// EscalationLeaseBlock is the manual-lease twin of escalationImmediatelyEligible. Breadth cycles
// with no scheduled lead were self-selecting a stuck escalation via `appleworm-mem lease -key` and
// re-running the same no-progress verify loop (quicklook-security-qlgenerator-oob-read-conversion:
// 62 rows in 3 days at attempts_since_progress=134, whose 72h stale cooldown NextEscalation
// honours). A lead NextEscalation would not hand out must not be claimable by hand either.
//
// reason is a typed token; overridable reports whether a declared new method/input/boundary
// (-override-new-method) may bypass it. Only the stale no-progress cooldown is overridable;
// resource / pre-target prerequisite / broken-tool blockers clear through a typed state delta.
// A worker that already holds the lease (escalate-next granted it) is never blocked.
func EscalationLeaseBlock(key, worker string, nowUnix int64) (reason string, overridable, blocked bool) {
	key = strings.TrimSpace(key)
	if key == "" || LeaseHeldBy(key, worker) {
		return "", false, false
	}
	want := trimYieldPrefix(key)
	// Hard (non-overridable) blocks win over the overridable cooldown regardless of map order,
	// so the answer is deterministic when several open rows share one key and matches
	// EscalationHardLeaseBlocks exactly.
	soft := ""
	for _, e := range readEscalations() {
		if e.Status != StatusOpen || trimYieldPrefix(strings.TrimSpace(e.LeadKey)) != want {
			continue
		}
		reason, overridable, blocked := escalationLeaseBlockReason(e, nowUnix)
		if !blocked {
			continue
		}
		if !overridable {
			return reason, false, true
		}
		if soft == "" {
			soft = reason
		}
	}
	if soft != "" {
		return soft, true, true
	}
	return "", false, false
}

// escalationLeaseBlockReason classifies one open escalation row for manual leasing. It is the
// single source of truth shared by EscalationLeaseBlock (the `lease` gate) and
// EscalationHardLeaseBlocks (the yield-plan producer filter).
func escalationLeaseBlockReason(e Escalation, nowUnix int64) (reason string, overridable, blocked bool) {
	switch {
	case strings.TrimSpace(e.ResourceBlockerSubtype) != "":
		return "escalation-resource-blocker subtype=" + strings.TrimSpace(e.ResourceBlockerSubtype), false, true
	case e.ToolContractBrokenUnix != 0:
		return "escalation-tool-contract-broken", false, true
	case preTargetParkActive(e, nowUnix):
		return "escalation-pre-target-prerequisite-blocked", false, true
	}
	if rem := EscalationStaleCooldownRemaining(e, nowUnix); rem > 0 {
		return fmt.Sprintf("escalation-stale-cooldown attempts_since_progress=%d remaining_sec=%d", e.AttemptsSinceProgress, rem), true, true
	}
	return "", false, false
}

// EscalationHardLeaseBlocks indexes every lead key (yield: prefix trimmed) that `lease` refuses
// even with -override-new-method: typed resource blocker, broken tool contract, or pre-target
// prerequisite park. Queue producers use it so they never emit a row the hunter can not lease.
// Without it, yield-plan next ranked such rows #1/#2 for 15+ cycles while every hunter lane
// silently skipped them and fell through to unforced breadth (2026-10-15).
func EscalationHardLeaseBlocks(nowUnix int64) map[string]string {
	out := map[string]string{}
	for _, e := range readEscalations() {
		if e.Status != StatusOpen {
			continue
		}
		key := trimYieldPrefix(strings.TrimSpace(e.LeadKey))
		if key == "" {
			continue
		}
		if reason, overridable, blocked := escalationLeaseBlockReason(e, nowUnix); blocked && !overridable {
			if _, seen := out[key]; !seen {
				out[key] = reason
			}
		}
	}
	return out
}
