package main

import (
	"sort"
	"strings"
	"sync"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Per-lead ledger predicates (terminal suppression, resource-delta gates, walled
// checks) each used to linear-scan the WHOLE feedback ledger once per lead. With
// 42k+ feedback rows and 3.6k variant-diff leads that is ~10^9 string operations,
// which pushed the `variant-diff-leads` producer to 3m04s and made `yield-plan
// next` blow its 240s deadline -- starving the hunt queue of every hunting lead.
//
// The fix is structural rather than per-call-site: index the ledger by normalized
// lead key ONCE per ledger slice, then have each predicate walk only its own
// bucket. The index is memoized on the identity of the backing slice, so every
// producer goroutine sharing opts.bountyFeedback builds it at most once.
//
// Ledger slices are load-once/read-only for the lifetime of a command (see
// yieldNextOptions.withLedgers), so caching on (backing array, length) is sound;
// a re-sliced or freshly loaded ledger yields a different key and its own index.

// normalizedLedgerLeadKey is the bucket key. It must be coarse enough that every
// per-lead predicate's own match test selects a SUBSET of the bucket, so callers
// can re-apply their exact comparison without changing semantics:
//
//   - exact matches (TrimSpace(r.Lead) == lead) imply equal normalized keys;
//   - alias-set matches ({k, "yield:"+k, legacy}) collapse to the same key,
//     because the "yield:" prefix is stripped here;
//   - case-insensitive matches are covered by lowercasing.
func normalizedLedgerLeadKey(lead string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(lead)), "yield:")
}

type ledgerSliceKey struct {
	head *learning.FeedbackRecord
	n    int
}

type feedbackLeadIndex struct {
	byLead  map[string][]int
	actions map[string]learning.FeedbackRecord
}

var (
	feedbackLeadIndexMu    sync.Mutex
	feedbackLeadIndexCache = map[ledgerSliceKey]*feedbackLeadIndex{}
)

func feedbackIndexFor(records []learning.FeedbackRecord) *feedbackLeadIndex {
	if len(records) == 0 {
		return &feedbackLeadIndex{byLead: map[string][]int{}, actions: map[string]learning.FeedbackRecord{}}
	}
	key := ledgerSliceKey{head: &records[0], n: len(records)}
	feedbackLeadIndexMu.Lock()
	defer feedbackLeadIndexMu.Unlock()
	if idx, ok := feedbackLeadIndexCache[key]; ok {
		return idx
	}
	idx := &feedbackLeadIndex{byLead: make(map[string][]int, len(records)/4+1), actions: make(map[string]learning.FeedbackRecord)}
	for i := range records {
		if strings.EqualFold(strings.TrimSpace(records[i].Kind), "action") {
			if id := strings.TrimSpace(records[i].ID); id != "" {
				idx.actions[id] = records[i]
			}
		}
		k := normalizedLedgerLeadKey(records[i].Lead)
		if k == "" {
			continue
		}
		idx.byLead[k] = append(idx.byLead[k], i)
	}
	feedbackLeadIndexCache[key] = idx
	return idx
}

func feedbackActionsByID(records []learning.FeedbackRecord) map[string]learning.FeedbackRecord {
	return feedbackIndexFor(records).actions
}

// feedbackRecordsForLeads returns every ledger row whose normalized lead key
// matches any of leads, in ascending original ledger order. Callers MUST still
// apply their own exact lead comparison; this only narrows the candidate set.
// Ascending order is preserved so reverse-iterating callers (which return on the
// newest matching row) keep identical semantics.
func feedbackRecordsForLeads(records []learning.FeedbackRecord, leads ...string) []learning.FeedbackRecord {
	if len(records) == 0 || len(leads) == 0 {
		return nil
	}
	idx := feedbackIndexFor(records)
	var positions []int
	seenKey := make(map[string]bool, len(leads))
	for _, lead := range leads {
		k := normalizedLedgerLeadKey(lead)
		if k == "" || seenKey[k] {
			continue
		}
		seenKey[k] = true
		positions = append(positions, idx.byLead[k]...)
	}
	if len(positions) == 0 {
		return nil
	}
	if len(seenKey) > 1 {
		sort.Ints(positions)
	}
	out := make([]learning.FeedbackRecord, 0, len(positions))
	for _, p := range positions {
		out = append(out, records[p])
	}
	return out
}

// resourceDeltaUnixBySubtype is a pure function of the ledger yet was recomputed
// inside per-lead gates, adding a full ledger scan per lead. Memoize per slice.
var (
	resourceDeltaSubtypeMu    sync.Mutex
	resourceDeltaSubtypeCache = map[ledgerSliceKey]map[string]int64{}
)

func resourceDeltaUnixBySubtypeCached(records []learning.FeedbackRecord) map[string]int64 {
	if len(records) == 0 {
		return map[string]int64{}
	}
	key := ledgerSliceKey{head: &records[0], n: len(records)}
	resourceDeltaSubtypeMu.Lock()
	defer resourceDeltaSubtypeMu.Unlock()
	if m, ok := resourceDeltaSubtypeCache[key]; ok {
		return m
	}
	m := resourceDeltaUnixBySubtype(records)
	resourceDeltaSubtypeCache[key] = m
	return m
}

// leadKeysSlice flattens a lead alias set into the lookup keys for the index.
func leadKeysSlice(leadKeys map[string]bool) []string {
	out := make([]string, 0, len(leadKeys))
	for k := range leadKeys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
