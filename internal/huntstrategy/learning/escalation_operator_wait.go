package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Awaiting-operator escalations.
//
// An open escalation whose NEXT action belongs to the operator (portal decision on a packaged finding,
// red-team sign-off, an addendum already built and waiting to be filed) must not be re-leased: every
// lease burns a hunter cycle that can only conclude "no new runtime work". This file is the ONE typed
// predicate for that state. It reads only typed PACKAGE_STATUS fields (status, owner, lead,
// base_package, updated_unix) and typed escalation fields (LeadKey, BasePackage, ImpactTierChange,
// LastProgressUnix); never note/reason prose. The escalation is never dropped: the predicate flips back
// to false the moment the operator changes the package (owner back to autonomous, a non-wait status) or
// the escalation records progress newer than the package update.

// PackageStatusView is the typed slice of a package's PACKAGE_STATUS.json this package reads.
type PackageStatusView struct {
	Dir         string
	Status      string
	Owner       string
	Lead        string
	BasePackage string
	UpdatedUnix int64
}

// PackageStatusReader loads one package directory's typed status. The default parses
// PACKAGE_STATUS.json as written; the appleworm-mem command replaces it with its normalizing reader
// (which infers owner for legacy records), so owner/status canonicalisation is defined once there.
var PackageStatusReader = defaultPackageStatusReader

func defaultPackageStatusReader(dir string) PackageStatusView {
	view := PackageStatusView{Dir: dir}
	raw, err := os.ReadFile(filepath.Join(dir, "PACKAGE_STATUS.json"))
	if err != nil {
		return view
	}
	var rec struct {
		Status      string `json:"status"`
		Owner       string `json:"owner"`
		Lead        string `json:"lead"`
		BasePackage string `json:"base_package"`
		UpdatedUnix int64  `json:"updated_unix"`
		UpdatedAt   string `json:"updated_at"`
	}
	if json.Unmarshal(raw, &rec) != nil {
		return view
	}
	view.Status = normalizePackageStatus(rec.Status)
	view.Owner = strings.ToLower(strings.TrimSpace(rec.Owner))
	view.Lead = strings.TrimSpace(rec.Lead)
	view.BasePackage = rec.BasePackage
	view.UpdatedUnix = rec.UpdatedUnix
	if view.UpdatedUnix == 0 {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(rec.UpdatedAt)); err == nil {
			view.UpdatedUnix = t.Unix()
		}
	}
	return view
}

// operatorWaitStatus lists the non-terminal package statuses whose next step is a human decision.
func operatorWaitStatus(status string) bool {
	switch status {
	case "gated-review", "submit-ready", "triage-ready", "addendum-ready", "follow-up-evidence", "hold":
		return true
	default:
		return false
	}
}

// PackageAddendumCovers reports whether a package under root that names base as its base_package, with
// status addendum-ready or sent, was updated at or after progressUnix. This is the single definition of
// "the tier upgrade on a sent ticket is already packaged" shared by the sent-addendum lane and the
// lifecycle predicate.
func PackageAddendumCovers(root, base string, progressUnix int64) bool {
	base = NormalizeBasePackage(base)
	if base == "" {
		return false
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		view := PackageStatusReader(filepath.Join(root, entry.Name()))
		if NormalizeBasePackage(view.BasePackage) != base {
			continue
		}
		if (view.Status == "addendum-ready" || view.Status == "sent") && view.UpdatedUnix >= progressUnix {
			return true
		}
	}
	return false
}

type packageStatusIndex struct {
	builtAt time.Time
	byName  map[string]PackageStatusView
	byLead  map[string][]PackageStatusView
}

var (
	packageIndexMu    sync.Mutex
	packageIndexCache = map[string]*packageStatusIndex{}
)

const packageIndexTTL = time.Second

// ResetPackageStatusIndexCache drops the short-lived package index (tests that rewrite a package
// status between lifecycle checks call it; production relies on the 1s TTL).
func ResetPackageStatusIndexCache() {
	packageIndexMu.Lock()
	packageIndexCache = map[string]*packageStatusIndex{}
	packageIndexMu.Unlock()
}

func loadPackageStatusIndex(root string) *packageStatusIndex {
	key, err := filepath.Abs(root)
	if err != nil {
		key = root
	}
	packageIndexMu.Lock()
	defer packageIndexMu.Unlock()
	if idx, ok := packageIndexCache[key]; ok && time.Since(idx.builtAt) < packageIndexTTL {
		return idx
	}
	idx := &packageStatusIndex{builtAt: time.Now(), byName: map[string]PackageStatusView{}, byLead: map[string][]PackageStatusView{}}
	for _, base := range []string{root, filepath.Join(root, "sent"), filepath.Join(root, "quarantine")} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() || (base == root && (entry.Name() == "sent" || entry.Name() == "quarantine")) {
				continue
			}
			if _, dup := idx.byName[entry.Name()]; dup {
				continue
			}
			view := PackageStatusReader(filepath.Join(base, entry.Name()))
			idx.byName[entry.Name()] = view
			if lead := EscalationQueueKey(view.Lead); lead != "" {
				idx.byLead[lead] = append(idx.byLead[lead], view)
			}
		}
	}
	for _, views := range idx.byLead {
		sort.SliceStable(views, func(i, j int) bool { return views[i].UpdatedUnix > views[j].UpdatedUnix })
	}
	packageIndexCache[key] = idx
	return idx
}

// EscalationOperatorWait explains why an escalation is awaiting the operator. Kind is a typed token.
type EscalationOperatorWait struct {
	Kind    string // "package-owner" | "addendum-filed"
	Package string
	Status  string
}

const (
	OperatorWaitPackageOwner  = "package-owner"
	OperatorWaitAddendumFiled = "addendum-filed"
)

// EscalationAwaitingOperator is the single predicate. It is true when either
//
//	(a) the escalation's resolved package (named by the lead key, else the package whose typed lead is
//	    this escalation) is owner=operator in a non-terminal operator-wait status, was updated at or
//	    after the escalation's last progress, and the escalation carries no ImpactTierChange; or
//	(b) the escalation's typed base package is sent, the escalation carries ImpactTierChange, and an
//	    addendum-ready/sent package naming that base was updated at or after the escalation's last
//	    progress (the tier upgrade is already packaged; the filing belongs to the operator).
func EscalationAwaitingOperator(e Escalation) (EscalationOperatorWait, bool) {
	if e.Status != StatusOpen {
		return EscalationOperatorWait{}, false
	}
	root := submissionsRoot()
	if e.ImpactTierChange {
		base := NormalizeBasePackage(e.BasePackage)
		if base == "" {
			return EscalationOperatorWait{}, false
		}
		idx := loadPackageStatusIndex(root)
		baseView, ok := idx.byName[filepath.Base(base)]
		if !ok || baseView.Status != "sent" {
			return EscalationOperatorWait{}, false
		}
		if PackageAddendumCovers(root, base, e.LastProgressUnix) {
			return EscalationOperatorWait{Kind: OperatorWaitAddendumFiled, Package: base, Status: "addendum-ready"}, true
		}
		return EscalationOperatorWait{}, false
	}
	idx := loadPackageStatusIndex(root)
	var candidates []PackageStatusView
	if name := submissionPackageNameFromEscalationKey(e.LeadKey); name != "" {
		if v, ok := idx.byName[name]; ok {
			candidates = append(candidates, v)
		}
	}
	if len(candidates) == 0 {
		candidates = idx.byLead[EscalationQueueKey(e.LeadKey)]
	}
	if len(candidates) == 0 {
		return EscalationOperatorWait{}, false
	}
	pkg := candidates[0] // newest typed update
	if pkg.Owner != "operator" || !operatorWaitStatus(pkg.Status) {
		return EscalationOperatorWait{}, false
	}
	if pkg.UpdatedUnix > 0 && pkg.UpdatedUnix < e.LastProgressUnix {
		return EscalationOperatorWait{}, false
	}
	return EscalationOperatorWait{Kind: OperatorWaitPackageOwner, Package: NormalizeBasePackage(pkg.Dir), Status: pkg.Status}, true
}

// AwaitingOperatorEscalations lists every open escalation the predicate holds for the operator. The
// yield queue filters its rows through this list so no lane re-serves them.
func AwaitingOperatorEscalations() []Escalation {
	var out []Escalation
	withEscalationLock(func() {
		for _, e := range readEscalations() {
			if _, ok := EscalationAwaitingOperator(e); ok {
				out = append(out, e)
			}
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].LeadKey < out[j].LeadKey })
	return out
}
