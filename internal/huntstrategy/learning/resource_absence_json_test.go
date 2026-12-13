package learning

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"testing"
)

// The runner derives its resource-absence subtype sets from config/resource-absence-subtypes.json.
// That file must equal ResourceAbsenceClass over the literals actually present in its switch.
func TestResourceAbsenceSubtypesJSONMatchesGo(t *testing.T) {
	raw, err := os.ReadFile("../../../config/resource-absence-subtypes.json")
	if err != nil {
		t.Fatal(err)
	}
	var exported map[string]string
	if err := json.Unmarshal(raw, &exported); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("escalation.go")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?s)func ResourceAbsenceClass\(.*?\n}\n`).Find(src)
	if fn == nil {
		t.Fatal("ResourceAbsenceClass not found")
	}
	var goSubtypes []string
	for _, c := range regexp.MustCompile(`(?s)case ([^:]*):`).FindAllSubmatch(fn, -1) {
		for _, m := range regexp.MustCompile(`"([a-z-]+)"`).FindAllSubmatch(c[1], -1) {
			goSubtypes = append(goSubtypes, string(m[1]))
		}
	}
	sort.Strings(goSubtypes)
	if len(goSubtypes) != len(exported) {
		t.Fatalf("subtype count drift: go=%d json=%d (%v)", len(goSubtypes), len(exported), goSubtypes)
	}
	for _, s := range goSubtypes {
		if exported[s] == "" || exported[s] != ResourceAbsenceClass(s) {
			t.Errorf("subtype %q: json class %q != go class %q", s, exported[s], ResourceAbsenceClass(s))
		}
	}
	if ResourceAbsenceClass("not-a-subtype") != "" {
		t.Error("unknown subtype must be unclassified")
	}
}
