package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const (
	memoryWatchFeedbackRepeatThreshold = 6
	memoryWatchLeadBurstThreshold      = 80
	memoryWatchRecentWindow            = 40
	memoryWatchRecentLeadThreshold     = 20
)

// MemoryWatchStats is a conservative MemoryGraft/MINJA-inspired health scan over
// APPLEWORM's append-only ledgers. It is not an exploit verdict and never edits memory;
// doctor uses it to surface suspicious memory shape before the bandit learns from
// poisoned or duplicate rows.
type MemoryWatchStats struct {
	Findings                       int
	DuplicateFindingSigs           int
	FeedbackObservations           int
	RepeatedFeedbackPayloads       int
	MaxFeedbackPayloadRepeat       int
	MaxFeedbackLeadBurst           int
	MaxFeedbackLeadBurstLead       string
	RecentFeedbackObservations     int
	RecentMaxFeedbackLeadBurst     int
	RecentMaxFeedbackLeadBurstLead string
	RepeatedFeedbackPayloadID      string
}

// OK reports whether the ledger shape is healthy enough to trust for autonomous
// ranking. Historical missing memory_write rows are checked separately by
// FeedbackStatsFor; this watch focuses on duplicate/poisoned shape.
func (s MemoryWatchStats) OK() bool {
	return s.DuplicateFindingSigs == 0 &&
		s.RepeatedFeedbackPayloads == 0 &&
		(s.MaxFeedbackLeadBurst < memoryWatchLeadBurstThreshold || s.RecentMaxFeedbackLeadBurst < memoryWatchRecentLeadThreshold)
}

func (s MemoryWatchStats) Detail() string {
	hot := "none"
	if s.MaxFeedbackLeadBurstLead != "" {
		hot = fmt.Sprintf("%s=%d", s.MaxFeedbackLeadBurstLead, s.MaxFeedbackLeadBurst)
	}
	recentHot := "none"
	if s.RecentMaxFeedbackLeadBurstLead != "" {
		recentHot = fmt.Sprintf("%s=%d/%d", s.RecentMaxFeedbackLeadBurstLead, s.RecentMaxFeedbackLeadBurst, s.RecentFeedbackObservations)
	}
	rep := "none"
	if s.RepeatedFeedbackPayloadID != "" {
		rep = fmt.Sprintf("%s=%d", s.RepeatedFeedbackPayloadID, s.MaxFeedbackPayloadRepeat)
	}
	return fmt.Sprintf("%d findings, %d duplicate sig(s), %d feedback obs, %d repeated payload group(s), max repeat %s, hottest lead %s, recent hottest lead %s", s.Findings, s.DuplicateFindingSigs, s.FeedbackObservations, s.RepeatedFeedbackPayloads, rep, hot, recentHot)
}

// MemoryWatch scans recent feedback plus all confirmed findings. The feedback
// limit mirrors doctor windows; pass 0 to scan all feedback records.
func MemoryWatch(feedbackLimit int) MemoryWatchStats {
	var st MemoryWatchStats
	seenFindingSigs := map[string]bool{}
	for _, f := range ConfirmedFindings() {
		st.Findings++
		sig := strings.TrimSpace(f.Sig)
		if sig == "" {
			continue
		}
		if seenFindingSigs[sig] {
			st.DuplicateFindingSigs++
			continue
		}
		seenFindingSigs[sig] = true
	}

	feedback := FeedbackRecords(feedbackLimit)
	retiredPayloads := memoryWatchRetiredPayloads(feedback)
	payloadCounts := map[string]int{}
	leadCounts := map[string]int{}
	var observed []FeedbackRecord
	for _, r := range feedback {
		if strings.ToLower(strings.TrimSpace(r.Kind)) != "observation" {
			continue
		}
		key := feedbackPayloadKey(r)
		if memoryWatchPayloadRetired(retiredPayloads, key, r.Unix) {
			continue
		}
		observed = append(observed, r)
		st.FeedbackObservations++
		lead := memoryWatchLeadKey(r)
		leadCounts[lead]++
		if n := leadCounts[lead]; n > st.MaxFeedbackLeadBurst {
			st.MaxFeedbackLeadBurst = n
			st.MaxFeedbackLeadBurstLead = lead
		}
		if key == "" {
			continue
		}
		payloadCounts[key]++
		if n := payloadCounts[key]; n > st.MaxFeedbackPayloadRepeat {
			st.MaxFeedbackPayloadRepeat = n
			st.RepeatedFeedbackPayloadID = lead
		}
	}
	for _, n := range payloadCounts {
		if n >= memoryWatchFeedbackRepeatThreshold {
			st.RepeatedFeedbackPayloads++
		}
	}

	recentStart := len(observed) - memoryWatchRecentWindow
	if recentStart < 0 {
		recentStart = 0
	}
	recentLeadCounts := map[string]int{}
	for _, r := range observed[recentStart:] {
		st.RecentFeedbackObservations++
		lead := memoryWatchLeadKey(r)
		recentLeadCounts[lead]++
		if n := recentLeadCounts[lead]; n > st.RecentMaxFeedbackLeadBurst {
			st.RecentMaxFeedbackLeadBurst = n
			st.RecentMaxFeedbackLeadBurstLead = lead
		}
	}
	return st
}

func memoryWatchRetiredPayloads(feedback []FeedbackRecord) map[string]int64 {
	retired := map[string]int64{}
	for _, r := range feedback {
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") ||
			strings.TrimSpace(r.ResolvedBy) == "" ||
			!strings.EqualFold(strings.TrimSpace(r.FailureClass), "none") {
			continue
		}
		key := strings.TrimSpace(r.ResolutionKey)
		if !strings.HasPrefix(key, "memory-watch:") {
			continue
		}
		if r.Unix > retired[key] {
			retired[key] = r.Unix
		}
	}
	return retired
}

func memoryWatchPayloadRetired(retired map[string]int64, payloadKey string, unix int64) bool {
	if payloadKey == "" {
		return false
	}
	resolvedAt := retired[memoryWatchPayloadResolutionKey(payloadKey)]
	return resolvedAt > 0 && unix > 0 && resolvedAt > unix
}

func memoryWatchPayloadResolutionKey(payloadKey string) string {
	if payloadKey == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(payloadKey))
	return "memory-watch:" + hex.EncodeToString(sum[:])
}

func normalizedWatchLead(lead string) string {
	lead = safeName(strings.TrimSpace(lead))
	if lead == "" {
		return "unknown"
	}
	return lead
}

func memoryWatchLeadKey(r FeedbackRecord) string {
	lead := normalizedWatchLead(r.Lead)
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Lead)), "appleworm-issue:") {
		return lead
	}
	if resolutionKey := feedbackIssueRecordResolutionKey(r); resolutionKey != "" {
		return lead + "__" + safeName(resolutionKey)
	}
	return lead
}

func feedbackPayloadKey(r FeedbackRecord) string {
	parts := []string{
		r.Lead,
		r.ActionType,
		r.Outcome,
		r.FailureClass,
		r.NextAction,
		normalizeWatchText(r.OracleResult),
	}
	for i := range parts {
		parts[i] = strings.ToLower(strings.TrimSpace(parts[i]))
	}
	if strings.Join(parts, "") == "" {
		return ""
	}
	return strings.Join(parts, "\x00")
}

func normalizeWatchText(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	if len(fields) > 80 {
		fields = fields[:80]
	}
	sort.Strings(fields)
	return strings.Join(fields, " ")
}
