package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// The blocker-unlock namespace is defined once in learning; the admin-lead predicate and the minted
// leads must agree with it, including the yield: and underscore spellings.
func TestBlockerUnlockNamespaceSharedWithLearning(t *testing.T) {
	for _, k := range []string{"blocker-unlock:x", "yield:blocker-unlock:x", "blocker-unlock_x", learning.BlockerUnlockLead("c:ab")} {
		if !hardwareSynthesisAdminLeadKey(k) || !learning.BlockerUnlockLeadKey(k) {
			t.Errorf("%q must be an admin / blocker-unlock lead", k)
		}
	}
	if hardwareSynthesisAdminLeadKey("some-lead") {
		t.Errorf("ordinary lead must not be an admin lead")
	}
	group := yieldNextBlockerGroup{class: "boundary-artifact", memberLeadKeys: []string{"a", "b"}}
	if k := yieldNextBlockerUnlockResolutionKey(group); !strings.HasPrefix(k, "blocker-unlock:boundary-artifact:") || !learning.BlockerUnlockLeadKey(k) {
		t.Errorf("resolution key %q", k)
	}
	if got := yieldNextBlockerUnlockItem(group).LeadKey; got != "blocker-unlock:boundary-artifact" {
		t.Errorf("minted lead %q", got)
	}
}
