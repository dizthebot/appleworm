package learning

import (
	"testing"
	"time"
)

func TestLeadLease(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !LeaseLead("exr-dimprod", "w1", 1800) {
		t.Fatal("first claim of a free lead must succeed")
	}
	if LeaseLead("exr-dimprod", "w2", 1800) {
		t.Fatal("a second worker must NOT claim a held lead")
	}
	if !LeaseLead("exr-dimprod", "w1", 1800) {
		t.Fatal("the holding worker may re-claim its own lead")
	}
	if !LeaseLead("usdz-quad", "w2", 1800) {
		t.Fatal("a different lead is independently claimable")
	}
	ReleaseLead("exr-dimprod")
	if !LeaseLead("exr-dimprod", "w2", 1800) {
		t.Fatal("after release, another worker can claim it")
	}
}

func TestLeadLeaseExpiry(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !LeaseLead("k", "w1", -1) { // ttl<=0 → default 1800; held by w1
		t.Fatal("claim should succeed")
	}
	// expired lease (ttl 0 forced via direct write) is reclaimable: simulate by claiming a fresh key
	// with a tiny ttl then a far-future check is not possible without time travel, so just assert the
	// empty-key fast path and that distinct keys don't interfere.
	if !LeaseLead("", "w9", 10) {
		t.Fatal("empty key is a no-op grant")
	}
	if LeaseLead("k", "w2", 10) {
		t.Fatal("w2 must not steal w1's unexpired lease")
	}
}

func TestActiveLease(t *testing.T) {
	SetDataRoot(t.TempDir())
	if ActiveLease("k") {
		t.Fatal("empty store should not report active lease")
	}
	if !LeaseLead("k", "w1", 1800) {
		t.Fatal("claim should succeed")
	}
	if !ActiveLease("k") {
		t.Fatal("held key should report active")
	}
	writeLeases(map[string]leaseRec{
		"k": {Worker: "w1", Unix: time.Now().Unix() - 10, TTL: 1},
	})
	if ActiveLease("k") {
		t.Fatal("expired key should not report active")
	}
	if !LeaseLead("k", "w2", 1800) {
		t.Fatal("expired key should be reclaimable after ActiveLease cleanup")
	}
}

func TestReleasePrefixOnlyDropsMatchingKeys(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !LeaseLead("yield:a", "w1", 1800) {
		t.Fatal("claim yield:a")
	}
	if !LeaseLead("yield:b", "w2", 1800) {
		t.Fatal("claim yield:b")
	}
	if !LeaseLead("escalate:c", "w3", 1800) {
		t.Fatal("claim escalate:c")
	}

	ReleasePrefix("yield:")

	if ActiveLease("yield:a") || ActiveLease("yield:b") {
		t.Fatal("yield prefix leases should be released")
	}
	if !ActiveLease("escalate:c") {
		t.Fatal("non-yield lease should be preserved")
	}
}

func TestRenewWorkerExtendsOnlyOwnUnexpiredLeases(t *testing.T) {
	SetDataRoot(t.TempDir())
	if !LeaseLead("scenekit", "cycle-5", 60) || !LeaseLead("yield:scenekit", "cycle-5", 60) || !LeaseLead("other", "cycle-19", 60) {
		t.Fatal("setup leases must be granted")
	}
	now := time.Now().Unix()
	withLeaseLock(func() {
		m := readLeases()
		r := m["scenekit"]
		r.Unix = now - 50 // 10s from expiry: a long cycle still running
		m["scenekit"] = r
		m["stale"] = leaseRec{Worker: "cycle-5", Unix: now - 120, TTL: 60} // already expired
		writeLeases(m)
	})
	if n := RenewWorker("cycle-5", 1800); n != 2 {
		t.Fatalf("renewed %d leases, want 2 (both live spellings held by cycle-5, not the expired one)", n)
	}
	m := readLeases()
	for _, k := range []string{"scenekit", "yield:scenekit"} {
		if r := m[k]; r.Worker != "cycle-5" || r.TTL != 1800 || r.Unix < now {
			t.Fatalf("%s not renewed: %+v", k, r)
		}
	}
	if r := m["other"]; r.TTL != 60 {
		t.Fatalf("another worker's lease must not be renewed: %+v", r)
	}
	if _, ok := m["stale"]; ok {
		t.Fatal("an expired lease must be dropped, never resurrected")
	}
	if LeaseLead("scenekit", "cycle-19", 1800) {
		t.Fatal("a renewed lease must keep excluding other workers")
	}
	if RenewWorker("cycle-5", 10); readLeases()["scenekit"].TTL != 1800 {
		t.Fatal("renewal must never shorten a longer grant")
	}
	if RenewWorker("", 1800) != 0 {
		t.Fatal("empty worker renews nothing")
	}
}
