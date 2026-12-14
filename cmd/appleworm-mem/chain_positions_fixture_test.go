package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Fixture helpers: bridges now compose only on typed positions, so fixtures that exercise the yield
// queue (not the composer) type their endpoints explicitly. A source endpoint is app-sandbox ->
// uid501-unsandboxed, a sink endpoint is uid501-unsandboxed -> kernel; both at primitive depth.

func typeChainFixtureNodes(nodes []chainNode, sourceKey, sinkKey string) []chainNode {
	out := append([]chainNode(nil), nodes...)
	for i := range out {
		switch out[i].LeadKey {
		case sourceKey:
			out[i].Requires, out[i].Grants, out[i].GrantRung, out[i].LinkStage = learning.PositionAppSandbox, learning.PositionUID501, "arbitrary-write", "primitive"
		case sinkKey:
			out[i].Requires, out[i].Grants, out[i].GrantRung, out[i].LinkStage = learning.PositionUID501, learning.PositionKernel, "arbitrary-write", "primitive"
		}
	}
	return out
}

func rewriteChainFixture(t *testing.T, path string, fn func(g map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]any
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	fn(g)
	out, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func typeChainFixtureRoles(t *testing.T, path string, roles map[string]string) {
	t.Helper()
	rewriteChainFixture(t, path, func(g map[string]any) {
		nodes, _ := g["nodes"].([]any)
		seen := map[string]bool{}
		for _, raw := range nodes {
			n, _ := raw.(map[string]any)
			key, _ := n["lead_key"].(string)
			role, ok := roles[key]
			if !ok {
				continue
			}
			seen[key] = true
			setFixtureRole(n, role)
		}
		for key, role := range roles {
			if seen[key] {
				continue
			}
			n := map[string]any{"lead_key": key, "stage": "validated-primitive", "status": "open", "source": "manual", "updated_at": "2026-07-15T00:00:00Z"}
			setFixtureRole(n, role)
			nodes = append(nodes, n)
		}
		g["nodes"] = nodes
	})
}

func setFixtureRole(n map[string]any, role string) {
	if role == "source" {
		n["requires"], n["grants"] = string(learning.PositionAppSandbox), string(learning.PositionUID501)
	} else {
		n["requires"], n["grants"] = string(learning.PositionUID501), string(learning.PositionKernel)
	}
	n["grant_rung"], n["link_stage"] = "arbitrary-write", "primitive"
}

// typeChainFixtureBridgeEndpoints types every non-pseudo bridge endpoint: the first role seen wins.
func typeChainFixtureBridgeEndpoints(t *testing.T, path string) {
	t.Helper()
	roles := map[string]string{}
	rewriteChainFixture(t, path, func(g map[string]any) {
		bridges, _ := g["bridges"].([]any)
		for _, raw := range bridges {
			b, _ := raw.(map[string]any)
			for _, f := range []struct{ field, role string }{{"source_lead_key", "source"}, {"sink_lead_key", "sink"}} {
				key, _ := b[f.field].(string)
				if key == "" || chainBridgePseudoLeadKey(key) {
					continue
				}
				if _, ok := roles[key]; !ok {
					roles[key] = f.role
				}
			}
		}
	})
	typeChainFixtureRoles(t, path, roles)
}

func typeChainFixtureNodeRoles(t *testing.T, path string, sources, sinks []string) {
	t.Helper()
	roles := map[string]string{}
	for _, k := range sources {
		roles[k] = "source"
	}
	for _, k := range sinks {
		roles[k] = "sink"
	}
	typeChainFixtureRoles(t, path, roles)
}
