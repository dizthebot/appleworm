package learning

import (
	"fmt"
	"strings"
	"testing"
)

func TestSummaryKeepsLiveSignalsBeforeLongKnowledge(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 30; i++ {
		RecordLearning("fuzz:exr", fmt.Sprintf("long reusable note %02d %s", i, strings.Repeat("detail ", 80)), true, RewardNovelCrash)
	}
	Observe(AttemptResult{
		Surface:  "fuzz:exr",
		Strategy: "dimprod",
		Outcome:  "parsed",
		Class:    "memory-safety-codec",
		Method:   "dimprod",
		Location: "libAppleEXR:decode",
	})

	s := Summary(50)
	knowledge := strings.Index(s, "LEARNED HUNTING KNOWLEDGE")
	if knowledge < 0 {
		t.Fatalf("summary missing knowledge block:\n%s", s)
	}
	for _, marker := range []string{"OUTCOME SIGNAL", "WIN-CLASS COVERAGE", "STRATEGY MEMORY"} {
		pos := strings.Index(s, marker)
		if pos < 0 {
			t.Fatalf("summary missing %s:\n%s", marker, s)
		}
		if pos > knowledge {
			t.Fatalf("%s should appear before long knowledge block under prompt caps", marker)
		}
	}
}
