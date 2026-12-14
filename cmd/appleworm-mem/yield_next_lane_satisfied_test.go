package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestChainLaneSatisfiedByFeedback(t *testing.T) {
	good := learning.FeedbackRecord{Kind: "observation", Lead: "L", Lane: "lane-a", Outcome: "leaked", FailureClass: "none", Artifact: "x", NextAction: "convert"}
	if !chainLaneSatisfiedByFeedback("L", "lane-a", []learning.FeedbackRecord{good}) {
		t.Fatal("typed satisfying observation must retire lane")
	}
	cases := map[string]func(r *learning.FeedbackRecord){
		"other lane":  func(r *learning.FeedbackRecord) { r.Lane = "lane-b" },
		"no lane":     func(r *learning.FeedbackRecord) { r.Lane = "" },
		"other lead":  func(r *learning.FeedbackRecord) { r.Lead = "M" },
		"failure":     func(r *learning.FeedbackRecord) { r.FailureClass = "transient-infra" },
		"no artifact": func(r *learning.FeedbackRecord) { r.Artifact = "" },
		"hold":        func(r *learning.FeedbackRecord) { r.Outcome = "hold" },
		"retry-later": func(r *learning.FeedbackRecord) { r.NextAction = "retry-later" },
		"action kind": func(r *learning.FeedbackRecord) { r.Kind = "action" },
	}
	for name, mut := range cases {
		r := good
		mut(&r)
		if chainLaneSatisfiedByFeedback("L", "lane-a", []learning.FeedbackRecord{r}) {
			t.Fatalf("%s must not satisfy", name)
		}
	}
}
