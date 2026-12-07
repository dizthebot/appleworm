package learning

import (
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/labresources"
)

type LabHardwareDemand struct {
	FailureSubtype string   `json:"failure_subtype"`
	Capability     string   `json:"capability"`
	Resources      []string `json:"resources,omitempty"`
	Leads          []string `json:"leads"`
	LeadCount      int      `json:"lead_count"`
	Hits           int      `json:"hits"`
	FirstUnix      int64    `json:"first_unix"`
	LastUnix       int64    `json:"last_unix"`
	MaxPriority    int      `json:"max_priority"`
	Typed          bool     `json:"typed"`
}

func normalizeLabCapability(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer("_", "-", " ", "-").Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

func configuredLabCapability(res labresources.Resources, haveInventory bool, capability string) bool {
	if capability == "" {
		return false
	}
	if !haveInventory {
		return false
	}
	for _, hardware := range res.Hardware {
		status := strings.ToLower(strings.TrimSpace(hardware.Status))
		if status == "unavailable" || status == "absent" || status == "disabled" {
			continue
		}
		for _, candidate := range hardware.Capabilities {
			if normalizeLabCapability(candidate) == capability {
				return true
			}
		}
	}
	return false
}

// LabHardwareDemandQueue projects typed external-resource blockers into one
// producer queue. Legacy rows without RequiredCapability remain as an untyped
// group; capability names are never guessed from prose.
func LabHardwareDemandQueue(limit int) []LabHardwareDemand {
	res, ok := LabResourcesInventory()
	return LabHardwareDemandQueueWithInventory(limit, res, ok)
}

// LabHardwareDemandQueueWithInventory is the deterministic projection used by
// the CLI so -config selects both inventory display and demand retirement.
func LabHardwareDemandQueueWithInventory(limit int, inventory labresources.Resources, haveInventory bool) []LabHardwareDemand {
	type group struct {
		d         LabHardwareDemand
		leads     map[string]bool
		resources map[string]bool
	}
	groups := map[string]*group{}
	for _, r := range FeedbackRecords(limit) {
		if r.ResourceDelta {
			continue
		}
		subtype := strings.ToLower(strings.TrimSpace(r.FailureSubtype))
		capability := normalizeLabCapability(r.RequiredCapability)
		isBlocker := strings.EqualFold(r.Kind, "observation") && strings.EqualFold(r.FailureClass, "transient-infra") && (subtype == "hardware-absent" || subtype == "device-absent" || subtype == "companion-absent")
		if !isBlocker || configuredLabCapability(inventory, haveInventory, capability) {
			continue
		}
		key := subtype + "|" + capability
		g := groups[key]
		if g == nil {
			g = &group{d: LabHardwareDemand{FailureSubtype: subtype, Capability: capability, Typed: capability != ""}, leads: map[string]bool{}, resources: map[string]bool{}}
			groups[key] = g
		}
		g.d.Hits++
		if g.d.FirstUnix == 0 || (r.Unix > 0 && r.Unix < g.d.FirstUnix) {
			g.d.FirstUnix = r.Unix
		}
		if r.Unix > g.d.LastUnix {
			g.d.LastUnix = r.Unix
		}
		if r.LeadPriority > g.d.MaxPriority {
			g.d.MaxPriority = r.LeadPriority
		}
		if lead := strings.TrimSpace(r.Lead); lead != "" && !g.leads[lead] {
			g.leads[lead] = true
			g.d.Leads = append(g.d.Leads, lead)
		}
		if resource := strings.TrimSpace(r.RequiredResource); resource != "" && !g.resources[resource] {
			g.resources[resource] = true
			g.d.Resources = append(g.d.Resources, resource)
		}
	}
	out := make([]LabHardwareDemand, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.d.Leads)
		sort.Strings(g.d.Resources)
		g.d.LeadCount = len(g.d.Leads)
		out = append(out, g.d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Typed != out[j].Typed {
			return out[i].Typed
		}
		if out[i].MaxPriority != out[j].MaxPriority {
			return out[i].MaxPriority > out[j].MaxPriority
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].Capability < out[j].Capability
	})
	return out
}
