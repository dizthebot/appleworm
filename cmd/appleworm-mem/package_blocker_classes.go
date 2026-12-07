package main

import (
	_ "embed"
	"encoding/json"
	"sort"
	"strings"
)

// packageBlockerClassesJSON is the single canonical PACKAGE_STATUS blocker_class
// vocabulary, shared with scripts/self_audit.py's shipping-blocker census. Before
// this file the Go producers and the Python census carried two drifted enums, so
// Go-emitted classes such as target-flag and free-form hunter classes surfaced as
// UNCLASSIFIED holds the census could not route.
//
//go:embed package_blocker_classes.json
var packageBlockerClassesJSON []byte

var packageBlockerClassCategories = mustLoadPackageBlockerClasses(packageBlockerClassesJSON)

func mustLoadPackageBlockerClasses(raw []byte) map[string]string {
	var doc struct {
		Classes map[string]string `json:"classes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Classes) == 0 {
		panic("package_blocker_classes.json: invalid or empty classes map")
	}
	return doc.Classes
}

// packageBlockerClassKnown reports whether bc is a typed blocker class: an exact
// vocabulary entry or one of the documented resource suffix families.
func packageBlockerClassKnown(bc string) bool {
	bc = strings.ToLower(strings.TrimSpace(bc))
	if bc == "" {
		return false
	}
	if _, ok := packageBlockerClassCategories[bc]; ok {
		return true
	}
	return strings.HasSuffix(bc, "-absent") || strings.HasSuffix(bc, "-unavailable")
}

func packageBlockerClassNames() []string {
	out := make([]string, 0, len(packageBlockerClassCategories))
	for k := range packageBlockerClassCategories {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
