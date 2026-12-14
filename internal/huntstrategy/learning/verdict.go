package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AppleVerdict is the REALIZED outcome of a submission to Apple: accepted, rejected, paid, marked a
// duplicate, or (worst) met with a standing-strike / removal threat. This is the ground-truth reward
// channel the loop was missing entirely — before this, the only signal was the internal artifact-shaped
// proxy, so the system could not tell "better at earning bounties" from "busier". A rejection or a
// standing strike now re-enters the feedback loop (recall digest + lead EV), not just a hand-edited
// denylist. There is no PII here; keep tickets/notes short.
type AppleVerdict struct {
	Unix    int64  `json:"unix"`
	Ticket  string `json:"ticket"`          // Apple OE ticket id (e.g. OE9000000000017)
	Surface string `json:"surface"`         // the lead/surface the submission covered
	Class   string `json:"class,omitempty"` // winClass; derived from Surface if empty
	Status  string `json:"status"`          // accepted | paid | rejected | duplicate | threatened | pending
	Tier    string `json:"tier,omitempty"`  // S | A | B | C | D
	USD     int    `json:"usd,omitempty"`   // realized (paid) or estimated award
	Note    string `json:"note,omitempty"`
	// TargetFlag is the TYPED Target-Flag state of the submission this verdict covers: "captured" when the
	// package's structured claims (QA_STATUS.json claims.target_flag) said the report rested on a captured
	// flag. Empty means unknown or not flag-backed. Reward gates read this field, never the Note prose.
	TargetFlag string `json:"target_flag,omitempty"`
	// AwardFactors are Apple's TYPED reasons for a reduced award (AwardFactor*). Apple's award letters
	// state them explicitly; keeping them out of Note prose is what lets the digest steer the next
	// submission instead of repeating the discounted shape.
	AwardFactors []string `json:"award_factors,omitempty"`
}

// Apple award-discount factors, from the four factors Apple's award letters name: the security
// context of the affected component, the attacker control proven at runtime, the device state the
// trigger requires, and the accuracy of the report.
const (
	AwardFactorUserspaceVictim     = "userspace-victim"
	AwardFactorRegisterControlOnly = "register-control-only"
	AwardFactorDeviceStateRequired = "device-state-required"
	AwardFactorReportAccuracy      = "report-accuracy"
)

// awardFactorSteer is the single definition of the factor set and of the per-factor fix the digest
// prints; ParseAwardFactors validates against its keys.
var awardFactorSteer = map[string]string{
	AwardFactorUserspaceVictim:     "the fault ran in a sandboxed userspace/DriverKit service, not the kernel: chain out of that victim or reach the kernel side before shipping",
	AwardFactorRegisterControlOnly: "register control is the lowest rung: drive it to program-counter control or an arbitrary write at a chosen address in the same victim (package-lint holds register-control captures)",
	AwardFactorDeviceStateRequired: "the trigger needed a non-default device state: find a default-state path or make the attacker establish the state",
	AwardFactorReportAccuracy:      "the report claimed more than the runtime evidence proved: headline only the domain and rung the artifact proves (package-lint domain-mismatch / rung-overclaim)",
}

// AwardFactorNames lists the valid award factors, sorted.
func AwardFactorNames() []string {
	out := make([]string, 0, len(awardFactorSteer))
	for k := range awardFactorSteer {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseAwardFactors parses a comma-separated factor list. An unknown factor is an error, never
// silently dropped.
func ParseAwardFactors(raw string) ([]string, error) {
	fs := canonicalAwardFactors(strings.Split(raw, ","))
	for _, f := range fs {
		if _, ok := awardFactorSteer[f]; !ok {
			return nil, fmt.Errorf("unknown award factor %q (valid: %s)", f, strings.Join(AwardFactorNames(), ","))
		}
	}
	return fs, nil
}

// canonicalAwardFactors trims, lower-cases, de-duplicates and sorts; it drops only empty entries.
func canonicalAwardFactors(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range in {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// VerdictTargetFlagCaptured is the AppleVerdict.TargetFlag value for a flag-backed submission. It mirrors the
// package claims enum (captured | not_applicable | not_captured); only "captured" is realized flag evidence.
const VerdictTargetFlagCaptured = "captured"

var verdictMu sync.Mutex

// TargetFlagRealizedAccepts is how many Apple tickets were accepted or paid with a captured Target Flag behind
// them. It is the realized evidence that the flag class pays: Reward() restores the top flag tier only once
// this is above zero. Typed and exact: latest verdict per ticket, status accepted|paid, TargetFlag==captured.
// Rejected, duplicate, threatened and pending flag-backed tickets prove nothing, and neither does a paid
// non-flag win, so a class-wide win cannot launder the flag arm.
func TargetFlagRealizedAccepts() int {
	n := 0
	for _, v := range latestVerdicts() {
		if v.Status != "accepted" && v.Status != "paid" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(v.TargetFlag), VerdictTargetFlagCaptured) {
			n++
		}
	}
	return n
}

func verdictFile() string { return dataPath("apple_verdicts.jsonl") }

func canonicalVerdictStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "accept", "accepted", "resolved", "fixed", "addressed", "in beta", "inbeta", "beta", "reproduced", "reproduce":
		// "Addressed" / "In Beta" on the Apple portal means a security fix is shipping — a credit/bounty
		// signal. "Reproduced" means Apple CONFIRMED the issue is a real, in-scope security bug (operator-
		// authoritative 2026-10-22): bounty/CVE not assigned yet, but it IS a realized ACCEPT, not a neutral
		// in-flight state. Counting "reproduced" as pending hid a large share of credited reports from the
		// reward loop's promotion logic (VerdictRealizedFactor/TargetFlagRealizedAccepts promote only on
		// accepted|paid). All count as accepted (matches the operator's portal-sync convention). Pending
		// stays only for genuinely undecided states (reviewing / in review / in progress).
		return "accepted"
	case "paid", "bounty", "awarded":
		return "paid"
	case "reject", "rejected", "not-actionable", "notactionable", "closed":
		return "rejected"
	case "dupe", "duplicate":
		return "duplicate"
	case "threat", "threatened", "strike", "removal", "warning":
		return "threatened"
	case "pending", "received", "reviewing", "in progress", "inprogress", "in review":
		// In-flight: Apple has the report and is actively working it. Not yet decided, but live upside.
		// NOTE: "reproduced" is NOT here — Apple "Reproduced" is an accepted confirmation (see above).
		return "pending"
	default:
		return "pending"
	}
}

// RecordVerdict appends a realized Apple verdict. Class is derived from the surface when omitted so the
// EV/recall joins work without the caller re-classifying.
func RecordVerdict(v AppleVerdict) AppleVerdict {
	if v.Unix == 0 {
		v.Unix = time.Now().Unix()
	}
	v.Status = canonicalVerdictStatus(v.Status)
	v.TargetFlag = strings.ToLower(strings.TrimSpace(v.TargetFlag))
	v.AwardFactors = canonicalAwardFactors(v.AwardFactors)
	if strings.TrimSpace(v.Class) == "" {
		// Class names the SUBMISSION, not one status row: a status-advance row (portal ingest, package-note
		// sync) inherits the class an earlier row typed, instead of re-deriving classify(title), which files
		// free-text portal titles as "other" and silently strips a typed win from its realized factor.
		if prev, ok := latestVerdicts()[verdictKey(v)]; ok && strings.TrimSpace(prev.Class) != "" && prev.Class != "other" {
			v.Class = prev.Class
		} else {
			v.Class = classify(v.Surface)
		}
	}
	verdictMu.Lock()
	defer verdictMu.Unlock()
	if line, err := json.Marshal(v); err == nil {
		_ = appendLineLocked(verdictFile(), append(line, '\n'))
	}
	return v
}

// LoadVerdicts reads the append-only verdict ledger (oldest first).
func LoadVerdicts() []AppleVerdict {
	verdictMu.Lock()
	defer verdictMu.Unlock()
	f, err := os.Open(verdictFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []AppleVerdict
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var v AppleVerdict
		if json.Unmarshal(sc.Bytes(), &v) == nil && v.Unix > 0 {
			out = append(out, v)
		}
	}
	return out
}

type verdictAgg struct {
	accepted, paid, rejected, duplicate, threatened, pending int
	paidUSD                                                  int
	acceptValue, paidValue                                   float64 // tier-weighted value of accepted/paid outcomes
	highTierWin                                              bool    // has a tier S/A/B accepted or paid outcome
}

// tierWeight maps an Apple bounty tier to a relative EV weight. Higher tiers are worth
// disproportionately more, so a single high-tier accept is not washed out by several zero-dollar
// rejects — a reject costs standing, not dollars.
func tierWeight(tier string) float64 {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "S":
		return 6.0
	case "A":
		return 4.0
	case "B":
		return 3.0
	case "C":
		return 2.0
	case "D":
		return 1.0
	default:
		return 1.5 // unknown tier: modest positive, between D and C
	}
}

// TierWeight exports tierWeight for callers outside this package (the bounty ranker's artifact-confidence
// prior keys off a cue's own ASSESSED tier, not a live verdict-ledger read — see bounty.go
// bountyArtifactConfidence). It never reads the ledger, so it stays pure in the caller's cue-only sense.
func TierWeight(tier string) float64 { return tierWeight(tier) }

// isHighTier reports whether a tier is S, A, or B — a banked win at these tiers means the class
// demonstrably pays and should not be down-weighted below neutral by later rejects.
func isHighTier(tier string) bool {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "S", "A", "B":
		return true
	}
	return false
}

// normalizeVerdictSurface is the typed identity of a surface: case- and whitespace-insensitive, never a
// substring. Every selection-facing surface comparison in this file goes through it.
func normalizeVerdictSurface(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// verdictKey is the identity a verdict row is de-duplicated on: the Apple ticket, else the surface.
func verdictKey(v AppleVerdict) string {
	if key := strings.TrimSpace(v.Ticket); key != "" {
		return key
	}
	return "surface:" + normalizeVerdictSurface(v.Surface)
}

// latestVerdicts returns the newest row per verdictKey. The ledger is append-only (a ticket's status
// advances pending -> accepted -> paid), so every reader that wants "what Apple said" must read this view,
// not raw rows.
func latestVerdicts() map[string]AppleVerdict {
	latest := map[string]AppleVerdict{}
	for _, v := range LoadVerdicts() {
		key := verdictKey(v)
		prev, ok := latest[key]
		switch {
		case !ok:
			latest[key] = v
		case v.Unix >= prev.Unix:
			// TargetFlag and AwardFactors describe the SUBMISSION, not one status row: a later
			// hand-recorded row that omits them must not erase what an earlier row established.
			if v.TargetFlag == "" {
				v.TargetFlag = prev.TargetFlag
			}
			if len(v.AwardFactors) == 0 {
				v.AwardFactors = prev.AwardFactors
			}
			latest[key] = v
		default:
			if prev.TargetFlag == "" {
				prev.TargetFlag = v.TargetFlag
			}
			if len(prev.AwardFactors) == 0 {
				prev.AwardFactors = v.AwardFactors
			}
			latest[key] = prev
		}
	}
	return latest
}

// DistinctVerdictCount is the number of Apple outcomes actually recorded: one per ticket (or per surface
// for ticketless rows), regardless of how many status-progression rows the append-only ledger holds. The
// payout-loop doctor compares sent packages against this, not against raw rows.
func DistinctVerdictCount() int { return len(latestVerdicts()) }

// aggregateVerdictsByClass tallies verdicts per class. The ledger is append-only, so one ticket may
// have several rows as its status advances (pending -> accepted); we keep only the LATEST row per
// ticket before tallying, which makes re-syncing the portal idempotent (no double-counting). Rows
// without a ticket are de-duplicated by surface. Accepted/paid outcomes are tier-weighted so a
// high-tier win is not erased by zero-dollar rejects.
func aggregateVerdictsByClass() map[string]verdictAgg {
	agg := map[string]verdictAgg{}
	for _, v := range latestVerdicts() {
		class := strings.TrimSpace(v.Class)
		if class == "" {
			class = classify(v.Surface)
		}
		a := agg[class]
		switch v.Status {
		case "accepted":
			a.accepted++
			a.acceptValue += tierWeight(v.Tier)
			if isHighTier(v.Tier) {
				a.highTierWin = true
			}
		case "paid":
			a.paid++
			a.paidUSD += v.USD
			a.paidValue += tierWeight(v.Tier)
			if isHighTier(v.Tier) {
				a.highTierWin = true
			}
		case "rejected":
			a.rejected++
		case "duplicate":
			a.duplicate++
		case "threatened":
			a.threatened++
		case "pending":
			a.pending++
		}
		agg[class] = a
	}
	return agg
}

const (
	// verdictDemoteFloor is the lowest multiplier a reject-only class can reach: it halves lead EV, it
	// never zeroes or skips the class (a killer finding in a reject-heavy class is still a killer finding).
	verdictDemoteFloor = 0.5
	// verdictDemoteStep is how far each unanswered reject beyond the first lowers the multiplier.
	verdictDemoteStep = 0.15
)

// VerdictRealizedFactor maps a class's realized Apple verdicts to a hunt-allocation multiplier, bounded
// [verdictDemoteFloor, 1.6]. It is TWO-SIDED since 2026-10-22: it used to be promote-only (2b725350), which
// meant a class Apple kept rejecting ranked exactly like a never-tried one, so the realized ledger could not
// correct the allocation (Target Flag submissions: 0 accepted / 2 rejected, yet the loop peaked on them).
//
//   - PROMOTE: tier-weighted accepted/paid wins (and, mildly, live in-flight tickets) raise it to at most 1.6.
//   - DEMOTE: only a class with ZERO accepted/paid tickets and at least two UNANSWERED rejects falls below
//     1.0. Unanswered = rejected + threatened - pending, so every ticket Apple is still working cancels one
//     reject. The first reject never counts (it is one submission's evidence problem, not a class signal),
//     and each further one lowers the factor by verdictDemoteStep down to verdictDemoteFloor.
//   - Never an avoidance: the floor is positive, a banked win disables demotion for good, duplicates are
//     neutral (Apple already knew the bug), and standing protection still lives in the per-submission
//     red-team + Gate-0 gates. A killer finding in a demoted class is still a killer finding; it just
//     does not get priority over classes that have actually paid.
func VerdictRealizedFactor(class string) float64 {
	class = strings.TrimSpace(class)
	if class == "" {
		return 1.0
	}
	a, ok := aggregateVerdictsByClass()[class]
	if !ok {
		return 1.0
	}
	return verdictRealizedFactorFromAgg(a)
}

// verdictUnansweredRejects is the number of decided rejections Apple has not offset with an in-flight ticket.
func verdictUnansweredRejects(a verdictAgg) int {
	if n := a.rejected + a.threatened - a.pending; n > 0 {
		return n
	}
	return 0
}

func verdictRealizedFactorFromAgg(a verdictAgg) float64 {
	if a.accepted+a.paid == 0 {
		if n := verdictUnansweredRejects(a); n > 1 {
			if d := 1.0 - verdictDemoteStep*float64(n-1); d > verdictDemoteFloor {
				return d
			}
			return verdictDemoteFloor
		}
	}
	boost := 2.0*a.paidValue + 1.0*a.acceptValue + 0.1*float64(a.pending)
	f := 1.0 + 0.1*boost
	if f > 1.6 {
		f = 1.6
	}
	return f
}

// turnedDownVerdicts lists, newest first and one per exact surface, the surfaces whose LATEST Apple verdict
// is rejected/duplicate/threatened and on which Apple has never accepted or paid anything. Typed: exact
// normalized-surface identity over the latest-per-ticket view, so an appeal that was later accepted, or a
// surface that also produced a paid bug, is not reported as turned down.
func turnedDownVerdicts() []AppleVerdict {
	productive := map[string]bool{}
	newest := map[string]AppleVerdict{}
	for _, v := range latestVerdicts() {
		s := normalizeVerdictSurface(v.Surface)
		if s == "" {
			continue
		}
		switch v.Status {
		case "accepted", "paid":
			productive[s] = true
		case "rejected", "duplicate", "threatened":
			if prev, ok := newest[s]; !ok || v.Unix > prev.Unix {
				newest[s] = v
			}
		}
	}
	out := make([]AppleVerdict, 0, len(newest))
	for s, v := range newest {
		if !productive[s] {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Unix != out[j].Unix {
			return out[i].Unix > out[j].Unix
		}
		return out[i].Surface < out[j].Surface
	})
	return out
}

// SurfaceVerdictNegative reports whether Apple turned down this exact surface (see turnedDownVerdicts).
// It is advisory standing-protection evidence for the recall digest and for gates that want it; it is a
// typed predicate, never a substring match, and it never down-weights a class.
func SurfaceVerdictNegative(surface string) bool {
	s := normalizeVerdictSurface(surface)
	if s == "" {
		return false
	}
	for _, v := range turnedDownVerdicts() {
		if normalizeVerdictSurface(v.Surface) == s {
			return true
		}
	}
	return false
}

// VerdictSummary is the recall digest: what Apple actually said, so the hunter steers toward classes
// that pay and away from classes that were rejected or drew a standing strike. Empty until the first
// verdict is recorded.
func VerdictSummary() string {
	agg := aggregateVerdictsByClass()
	if len(agg) == 0 {
		return ""
	}
	classes := make([]string, 0, len(agg))
	for c := range agg {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	var b strings.Builder
	b.WriteString("APPLE VERDICTS — realized submission outcomes (ground truth). Hunt EVERY class on per-finding merit; these counts guide SUBMISSION quality (what artifact a report must carry to survive), NOT which classes to hunt or avoid.\n")
	for _, c := range classes {
		a := agg[c]
		bits := []string{}
		if a.paid > 0 {
			bits = append(bits, fmt.Sprintf("%d paid ($%d)", a.paid, a.paidUSD))
		}
		if a.accepted > 0 {
			bits = append(bits, fmt.Sprintf("%d accepted", a.accepted))
		}
		if a.pending > 0 {
			bits = append(bits, fmt.Sprintf("%d in-flight", a.pending))
		}
		if a.rejected > 0 {
			bits = append(bits, fmt.Sprintf("%d rejected", a.rejected))
		}
		if a.duplicate > 0 {
			bits = append(bits, fmt.Sprintf("%d duplicate", a.duplicate))
		}
		if a.threatened > 0 {
			bits = append(bits, fmt.Sprintf("%d STANDING-STRIKE", a.threatened))
		}
		// Steer is per-SUBMISSION guidance (what a report needs to survive), never "avoid the class".
		// We hunt every class; realized rejects/strikes only raise the evidence bar for shipping.
		steer := ""
		switch {
		case a.threatened > 0:
			steer = " — Apple struck a static-only submission here; hunt freely, but NEVER ship without a runtime Gate-0 artifact"
		case a.paid+a.accepted > 0:
			if a.rejected+a.duplicate > a.paid+a.accepted {
				steer = " — pays; hunt freely, but ship only a materially stronger artifact than the rejected ones"
			} else {
				steer = " — pays; pursue siblings/variants"
			}
		case a.rejected+a.duplicate > 0:
			steer = " — rejects here were evidence/impact, not the class; hunt freely, ship only a strong distinct-victim artifact"
		}
		b.WriteString(fmt.Sprintf("- %s: %s%s\n", c, strings.Join(bits, ", "), steer))
	}
	if line := awardDiscountSummary(); line != "" {
		b.WriteString(line)
	}
	// Surfaces Apple closed. learning.Summary() feeds this digest into every hunt and overseer prompt, so this
	// is where the surface-level verdict becomes live. It is per-SUBMISSION guidance (the bar a repeat report
	// must clear), never "stay away": a different primitive on the same surface is a different bug.
	if down := turnedDownVerdicts(); len(down) > 0 {
		const shown = 8
		parts := make([]string, 0, shown+1)
		for i, v := range down {
			if i == shown {
				parts = append(parts, fmt.Sprintf("+%d more (appleworm-mem verdict list)", len(down)-shown))
				break
			}
			surface := strings.TrimSpace(v.Surface)
			if r := []rune(surface); len(r) > 80 {
				surface = string(r[:80]) + "…"
			}
			ref := v.Status
			if t := strings.TrimSpace(v.Ticket); t != "" {
				ref += " " + t
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", surface, ref))
		}
		b.WriteString("APPLE TURNED DOWN these exact surfaces — hunt them on per-finding merit, but a new finding there must be a DISTINCT primitive with a materially stronger distinct-victim artifact than the one Apple closed: " + strings.Join(parts, "; ") + "\n")
	}
	return b.String()
}

// ---------------------------------------------------------------------------------------------------
// Verdict sync: ingest Apple dispositions that were already written into PACKAGE_STATUS.json notes.
//
// Nothing populated the verdict ledger, so ~30 sent packages produced 2 rows and the reward loop was
// optimizing internal proxies. `appleworm-mem verdict sync` closes that for every outcome a human has
// already written down. It invents nothing: a package with no explicit disposition is skipped.
//
// Free-text keyword parsing is allowed HERE and only here (ingesting human prose is the point). The
// output is typed (status enum, ticket, tier, usd) and every selection gate keeps reading typed fields.
// ---------------------------------------------------------------------------------------------------

const (
	VerdictSyncActionRecorded    = "recorded"
	VerdictSyncActionWouldRecord = "would-record"
	VerdictSyncActionSkipped     = "skipped"

	VerdictSyncSkipNoDisposition   = "no-disposition"
	VerdictSyncSkipUnchanged       = "unchanged"
	VerdictSyncSkipLedgerAhead     = "ledger-ahead"
	VerdictSyncSkipInternalDup     = "internal-duplicate"
	VerdictSyncSkipAmbiguousTicket = "ambiguous-ticket"
	// VerdictSyncSkipNoTicket: a portal entry named no Apple ticket, so it can only key by surface.
	VerdictSyncSkipNoTicket = "no-ticket"
)

// VerdictSyncRow is the outcome for one sent package.
type VerdictSyncRow struct {
	Package string `json:"package"`
	Ticket  string `json:"ticket,omitempty"`
	Surface string `json:"surface,omitempty"`
	Class   string `json:"class,omitempty"`
	Status  string `json:"status,omitempty"`
	Tier    string `json:"tier,omitempty"`
	USD     int    `json:"usd,omitempty"`
	Action  string `json:"action"`
	Reason  string `json:"reason,omitempty"`
}

// VerdictSyncResult is the whole pass.
type VerdictSyncResult struct {
	Dir         string           `json:"dir"`
	DryRun      bool             `json:"dry_run"`
	Scanned     int              `json:"scanned"`
	Recorded    int              `json:"recorded"`
	WouldRecord int              `json:"would_record"`
	Skipped     int              `json:"skipped"`
	Rows        []VerdictSyncRow `json:"rows"`
}

type verdictSyncPackage struct {
	Status      string `json:"status"`
	Reason      string `json:"reason"`
	Note        string `json:"note"`
	Ticket      string `json:"ticket"`
	AppleTicket string `json:"apple_ticket"`
	Surface     string `json:"surface"`
	Lead        string `json:"lead"`
	Tier        string `json:"tier"`
}

func readVerdictSyncPackage(dir string) (verdictSyncPackage, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "PACKAGE_STATUS.json"))
	if err != nil {
		return verdictSyncPackage{}, false
	}
	var rec verdictSyncPackage
	if json.Unmarshal(raw, &rec) != nil {
		return verdictSyncPackage{}, false
	}
	return rec, true
}

// SyncVerdictsFromPackages scans <dir>/*, <dir>/quarantine/* and <dir>/sent/* (the same three bases the
// doctor's sent-state lookup spans) for sent-state packages (sent, submitted, duplicate-sent), parses any
// explicit Apple disposition out of their note/reason, and records it. It is idempotent and advance-only:
// an unchanged ticket is not re-recorded, and a decided ledger row is never rewritten by a package note
// (only pending -> any decision and accepted -> paid advance). dryRun reports and writes nothing.
func SyncVerdictsFromPackages(dir string, dryRun bool) (VerdictSyncResult, error) {
	res := VerdictSyncResult{Dir: dir, DryRun: dryRun, Rows: []VerdictSyncRow{}}
	if _, err := os.ReadDir(dir); err != nil {
		return res, err
	}
	latest := latestVerdicts()
	for _, base := range []string{dir, filepath.Join(dir, "quarantine"), filepath.Join(dir, "sent")} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pkgDir := filepath.Join(base, e.Name())
			rec, ok := readVerdictSyncPackage(pkgDir)
			if !ok {
				continue
			}
			status := normalizePackageStatus(rec.Status)
			if status != "sent" && status != "duplicate-sent" {
				continue
			}
			res.Scanned++
			row := verdictSyncPackageRow(e.Name(), pkgDir, rec, status, latest, dryRun)
			switch row.Action {
			case VerdictSyncActionRecorded:
				res.Recorded++
			case VerdictSyncActionWouldRecord:
				res.WouldRecord++
			default:
				res.Skipped++
			}
			res.Rows = append(res.Rows, row)
		}
	}
	return res, nil
}

var verdictUnixPrefixRe = regexp.MustCompile(`^\d+-`)

func verdictSyncPackageRow(name, pkgDir string, rec verdictSyncPackage, status string, latest map[string]AppleVerdict, dryRun bool) VerdictSyncRow {
	row := VerdictSyncRow{Package: name, Action: VerdictSyncActionSkipped}
	text := strings.TrimSpace(rec.Note + "\n" + rec.Reason)
	// Resolve the ticket first so every row, including skipped ones, tells the operator which Apple
	// ticket still has no recorded outcome.
	ticket, ambiguous := verdictSyncTicket(rec, text)
	row.Ticket = ticket
	// APPLEWORM's own duplicate bookkeeping (status duplicate-sent, reason duplicate-*) says "this package
	// duplicates one we already sent". It is not Apple declaring a duplicate; recording it would plant a
	// fake Apple verdict and mark a real surface negative. The verdict belongs on the canonical package.
	if status == "duplicate-sent" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec.Reason)), "duplicate-") {
		row.Reason = VerdictSyncSkipInternalDup
		return row
	}
	disp, ok := parseVerdictDisposition(text)
	if !ok {
		row.Reason = VerdictSyncSkipNoDisposition
		return row
	}
	if ambiguous {
		row.Reason = VerdictSyncSkipAmbiguousTicket
		return row
	}
	if disp.Tier == "" {
		if t := strings.ToUpper(strings.TrimSpace(rec.Tier)); len(t) == 1 && strings.Contains("SABCD", t) &&
			(disp.Status == "accepted" || disp.Status == "paid") {
			disp.Tier = t
		}
	}
	base := verdictUnixPrefixRe.ReplaceAllString(name, "")
	surface := firstNonEmpty(strings.TrimSpace(rec.Surface), firstNonEmpty(strings.TrimSpace(rec.Lead), base))
	cand := AppleVerdict{
		Ticket:  ticket,
		Surface: surface,
		Class:   classify(strings.Join([]string{surface, rec.Lead, base}, " ")),
		Status:  disp.Status,
		Tier:    disp.Tier,
		USD:     disp.USD,
		Note:    "verdict-sync " + name + ": " + clipVerdictNote(firstNonEmpty(strings.TrimSpace(rec.Note), text), 160),
		// Typed, from the package's structured claims sidecar; never inferred from the note prose.
		TargetFlag: verdictSyncTargetFlag(pkgDir),
	}
	row.Ticket, row.Surface, row.Class, row.Status, row.Tier, row.USD = cand.Ticket, cand.Surface, cand.Class, cand.Status, cand.Tier, cand.USD
	key := verdictKey(cand)
	prev, hasPrev := latest[key]
	if advance, why := verdictSyncAdvances(prev, hasPrev, cand); !advance {
		row.Reason = why
		return row
	}
	if dryRun {
		row.Action = VerdictSyncActionWouldRecord
		latest[key] = cand
		return row
	}
	row.Action = VerdictSyncActionRecorded
	latest[key] = RecordVerdict(cand)
	return row
}

// verdictQAStatusFilename is the package-root claims sidecar the package linter gates on
// (cmd/appleworm-mem packageQAStatusFilename). Duplicated here because package main cannot be imported.
const verdictQAStatusFilename = "QA_STATUS.json"

// verdictSyncTargetFlag reads the package's STRUCTURED Target-Flag claim (QA_STATUS.json
// claims.target_flag, the captured | not_applicable | not_captured enum). Only "captured" marks the
// submission flag-backed; a missing or unreadable sidecar, any other value, or a note that merely says
// "target flag" in prose yields "". This is the sole producer of AppleVerdict.TargetFlag, so the
// Reward() flag tier can only be restored by a ticket whose package declared a captured flag.
func verdictSyncTargetFlag(pkgDir string) string {
	raw, err := os.ReadFile(filepath.Join(pkgDir, verdictQAStatusFilename))
	if err != nil {
		return ""
	}
	var qa struct {
		Claims struct {
			TargetFlag string `json:"target_flag"`
		} `json:"claims"`
	}
	if json.Unmarshal(raw, &qa) != nil {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(qa.Claims.TargetFlag), VerdictTargetFlagCaptured) {
		return VerdictTargetFlagCaptured
	}
	return ""
}

// verdictSyncAdvances is the advance-only rule. A package note may move a ticket forward (nothing -> any,
// pending -> decided, accepted -> paid) but never rewrite a decided ledger state: a hand-recorded
// `verdict record` outcome outranks a possibly stale note.
func verdictSyncAdvances(prev AppleVerdict, hasPrev bool, cand AppleVerdict) (bool, string) {
	switch {
	case !hasPrev:
		return true, ""
	case prev.Status == cand.Status:
		return false, VerdictSyncSkipUnchanged
	case prev.Status == "pending":
		return true, ""
	case prev.Status == "accepted" && cand.Status == "paid":
		return true, ""
	}
	return false, VerdictSyncSkipLedgerAhead
}

func clipVerdictNote(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

var verdictOERe = regexp.MustCompile(`(?i)\boe\d+\b`)

// verdictSyncTicket resolves the Apple ticket for a package. A structured ticket/apple_ticket field wins
// over tickets merely mentioned in prose; two different candidates are ambiguous and the package is skipped,
// because attributing a disposition to the wrong ticket is worse than recording nothing.
func verdictSyncTicket(rec verdictSyncPackage, text string) (ticket string, ambiguous bool) {
	distinct := func(candidates []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, c := range candidates {
			c = strings.ToUpper(strings.TrimSpace(c))
			if c != "" && verdictOERe.MatchString(c) && !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
		return out
	}
	var structured []string
	for _, c := range []string{rec.AppleTicket, rec.Ticket} {
		if m := verdictOERe.FindString(c); m != "" {
			structured = append(structured, m)
		}
	}
	for _, ids := range [][]string{distinct(structured), distinct(verdictOERe.FindAllString(text, -1))} {
		switch len(ids) {
		case 0:
			continue
		case 1:
			return ids[0], false
		default:
			return "", true
		}
	}
	return "", false
}

type verdictDisposition struct {
	Status string
	Tier   string
	USD    int
}

type verdictRule struct {
	status string
	re     *regexp.Regexp
	// attr, when set, is the attribution the matching sentence must also carry. Outcome words ("rejected",
	// "addressed", "not actionable", "standing strike") are common in APPLEWORM-internal prose (red-team, package-lint,
	// the rulebook), so on their own they are not an Apple disposition: the sentence has to tie them to
	// Apple, the portal or a ticket.
	attr *regexp.Regexp
}

var (
	verdictAttrAny   = regexp.MustCompile(`(?i)\b(?:apple|portal|ticket|oe\d+)\b`)
	verdictAttrApple = regexp.MustCompile(`(?i)\b(?:apple|portal)\b`)
)

// The explicit keyword table. Phrases, not bare words: "Apple Security Bounty" is the programme name, not a
// payout; "duplicate-submitted-surface" / "duplicate re-ranking" are APPLEWORM bookkeeping, not Apple declaring a
// duplicate (note the trailing-character class, which stops a hyphenated token from reading as the word).
var verdictRules = []verdictRule{
	{"threatened", regexp.MustCompile(`(?i)\bstanding[- ]strike\b|\bremoval\s+(?:threat|warning|from\s+(?:the\s+)?(?:apple\s+)?(?:security\s+)?(?:bounty\s+)?program)\b|\b(?:threat(?:en(?:ed|ing)?)?|warned)\s+(?:of\s+|with\s+)?(?:program\s+)?removal\b`), verdictAttrAny},
	// an amount directly after a payout word is an explicit award; a bare "paid"/"awarded" needs attribution.
	{"paid", regexp.MustCompile(`(?i)\b(?:bounty|award(?:ed)?|reward(?:ed)?|paid|payout)\s*(?:of|:|=)?\s*\$\s?\d|\$\s?\d[\d,]*(?:\.\d+)?[km]?\s+(?:bounty|award|reward)\b`), nil},
	{"paid", regexp.MustCompile(`(?i)\b(?:paid|awarded)\b`), verdictAttrAny},
	{"accepted", regexp.MustCompile(`(?i)\bportal\b[^.;\n]{0,40}\b(?:accepted|addressed|in\s+beta|resolved|fixed)\b`), nil},
	{"accepted", regexp.MustCompile(`(?i)\b(?:accepted|addressed)\b|\b(?:fixed|patched|resolved)\s+in\s+(?:macos|ios|ipados|watchos|tvos|visionos|safari|xcode)\b`), verdictAttrAny},
	{"rejected", regexp.MustCompile(`(?i)\b(?:rejected|declined)\b|\bnot[- ]actionable\b|\bno[- ]security[- ]issue\b|\bnot\s+a\s+security\s+(?:issue|vulnerability|bug|concern)\b`), verdictAttrAny},
	{"duplicate", regexp.MustCompile(`(?i)\b(?:apple|portal)\b[^.;\n]{0,40}\bduplicate(?:[\s,.;:)!?]|$)`), nil},
	{"duplicate", regexp.MustCompile(`(?i)\b(?:marked|closed|flagged|deemed|declared|treated)\s+(?:as\s+)?(?:a\s+)?duplicate(?:[\s,.;:)!?]|$)|\bduplicate\s+of\s+(?:oe\d+|an?\s+(?:existing|earlier|previous|prior|known)\b|another\s+report)`), verdictAttrApple},
	{"pending", regexp.MustCompile(`(?i)\b(?:portal|apple)\b[^.;\n]{0,40}\b(?:reviewing|received|reproduced|in\s+review|in\s+progress|under\s+review)\b`), nil},
	{"pending", regexp.MustCompile(`(?i)\bstatus\s*[:=]?\s*(?:reviewing|reproduced|in\s+review|under\s+review)\b`), verdictAttrAny},
}

var (
	// dotted identifiers (com.apple.security.print, 26.6.1) would otherwise read as the word "apple".
	verdictDottedIDRe      = regexp.MustCompile(`\b[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,}\b`)
	verdictSentenceBreakRe = regexp.MustCompile(`\.\s|\.$|\n`)
	verdictTierRe          = regexp.MustCompile(`(?i)\btier[\s:=-]*([sabcd])(\s*/\s*[sabcd])?\b`)
	verdictUSDRe           = regexp.MustCompile(`\$\s?(\d[\d,]*(?:\.\d+)?)([kKmM])?\b`)
)

// Words that, directly before a keyword inside the same clause, turn it into a non-disposition:
// negations ("not rejected", "no bounty awarded") and hypotheticals ("estimated bounty", "if accepted").
var verdictGuardWords = map[string]bool{
	"no": true, "not": true, "never": true, "without": true, "nor": true, "neither": true, "cannot": true,
	"if": true, "whether": true, "would": true, "could": true, "may": true, "might": true, "should": true,
	"estimated": true, "estimate": true, "expected": true, "expecting": true, "potential": true, "potentially": true,
	"hope": true, "hoping": true, "maybe": true, "perhaps": true, "awaiting": true, "until": true, "unless": true,
	"once": true, "max": true, "maximum": true, "ceiling": true,
}

func verdictMentionGuarded(text string, start int) bool {
	clause := text[:start]
	if i := strings.LastIndexAny(clause, ",;:.!?()\n"); i >= 0 {
		clause = clause[i+1:]
	}
	words := strings.Fields(strings.ToLower(clause))
	if len(words) > 3 {
		words = words[len(words)-3:]
	}
	for _, w := range words {
		w = strings.Trim(w, `"'`)
		if verdictGuardWords[w] || strings.HasSuffix(w, "n't") || strings.HasSuffix(w, "n’t") {
			return true
		}
	}
	return false
}

func verdictSentenceAttributed(text string, start int, attr *regexp.Regexp) bool {
	lo, hi := 0, len(text)
	for _, b := range verdictSentenceBreakRe.FindAllStringIndex(text, -1) {
		if b[1] <= start {
			lo = b[1]
		} else if b[0] >= start {
			hi = b[0]
			break
		}
	}
	return attr.MatchString(text[lo:hi])
}

// parseVerdictDisposition maps an operator note to a disposition, or (zero, false) when it records none.
// Precedence: threatened > paid > the most recently mentioned of accepted/rejected/duplicate/pending
// (human notes are chronological, so "Reviewing ... then rejected" is rejected).
func parseVerdictDisposition(text string) (verdictDisposition, bool) {
	text = verdictDottedIDRe.ReplaceAllString(text, "<id>")
	has := map[string]bool{}
	lastAt := map[string]int{}
	for _, rule := range verdictRules {
		for _, m := range rule.re.FindAllStringIndex(text, -1) {
			if verdictMentionGuarded(text, m[0]) || (rule.attr != nil && !verdictSentenceAttributed(text, m[0], rule.attr)) {
				continue
			}
			has[rule.status] = true
			if m[0] >= lastAt[rule.status] {
				lastAt[rule.status] = m[0]
			}
		}
	}
	status := ""
	switch {
	case has["threatened"]:
		status = "threatened"
	case has["paid"]:
		status = "paid"
	default:
		best := -1
		for _, s := range []string{"accepted", "rejected", "duplicate", "pending"} {
			if has[s] && lastAt[s] > best {
				status, best = s, lastAt[s]
			}
		}
	}
	if status == "" {
		return verdictDisposition{}, false
	}
	d := verdictDisposition{Status: status}
	if status == "accepted" || status == "paid" {
		d.Tier = verdictSingleTier(text)
	}
	if status == "paid" {
		d.USD = verdictSingleUSD(text)
	}
	return d, true
}

// verdictSingleTier returns the one explicitly stated bounty tier, or "" when none or conflicting
// ("Tier A/B" is a range, not a tier).
func verdictSingleTier(text string) string {
	tiers := map[string]bool{}
	for _, m := range verdictTierRe.FindAllStringSubmatch(text, -1) {
		if strings.TrimSpace(m[2]) != "" {
			return ""
		}
		tiers[strings.ToUpper(m[1])] = true
	}
	if len(tiers) != 1 {
		return ""
	}
	for t := range tiers {
		return t
	}
	return ""
}

// verdictSingleUSD returns the one dollar amount in the text ($50000, $25,000, $50k, $1.5M), or 0 when there
// is none or more than one (we cannot tell the award from a ceiling).
func verdictSingleUSD(text string) int {
	amounts := map[int]bool{}
	for _, m := range verdictUSDRe.FindAllStringSubmatch(text, -1) {
		f, err := strconv.ParseFloat(strings.ReplaceAll(m[1], ",", ""), 64)
		if err != nil || f <= 0 {
			continue
		}
		switch m[2] {
		case "k", "K":
			f *= 1e3
		case "m", "M":
			f *= 1e6
		}
		if n := int(f + 0.5); n > 0 && n <= 10_000_000 {
			amounts[n] = true
		}
	}
	if len(amounts) != 1 {
		return 0
	}
	for n := range amounts {
		return n
	}
	return 0
}

// awardDiscountSummary is the digest line for typed award discounts: which factors Apple applied, on
// which tickets, and the fix each one demands of the next submission. Empty until one is recorded.
func awardDiscountSummary() string {
	tickets := map[string][]string{}
	for key, v := range latestVerdicts() {
		for _, f := range v.AwardFactors {
			tickets[f] = append(tickets[f], strings.TrimPrefix(key, "surface:"))
		}
	}
	if len(tickets) == 0 {
		return ""
	}
	factors := make([]string, 0, len(tickets))
	for f := range tickets {
		factors = append(factors, f)
	}
	sort.Strings(factors)
	parts := make([]string, 0, len(factors))
	for _, f := range factors {
		ts := tickets[f]
		sort.Strings(ts)
		if len(ts) > 3 {
			ts = append(append([]string(nil), ts[:3]...), fmt.Sprintf("+%d", len(ts)-3))
		}
		steer := awardFactorSteer[f]
		if steer == "" {
			steer = "unrecognised factor; re-record with appleworm-mem verdict record -award-factors"
		}
		parts = append(parts, fmt.Sprintf("%s x%d (%s): %s", f, len(tickets[f]), strings.Join(ts, ","), steer))
	}
	return "APPLE AWARD DISCOUNTS — typed reasons Apple paid a lower tier; the next submission must not repeat them: " + strings.Join(parts, "; ") + "\n"
}
