package intelligence

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const upstreamLedger = testLedgerHeader +
	"WebKit\tWebContent\tDOM GC marker\thtml\tmemory-safety-codec\tdisasm-diff\tqlmanage trigger on crafted file\tnote text here\tw\tcommpage-user\tv\tu\topen\twebkit-webcore-dom-gc-marker:dom\n" +
	"WebKit\tWebContent\tJSC wasm tier-up\twasm\tmemory-safety-codec\tdisasm-diff\tqlmanage trigger on crafted file\tnote text here\tw\tcommpage-user\tv\tu\topen\twebkit-jsc-wasm-tierup:retired-callee-repatch-uaf\n"

func TestDeriveAppleCVEPrescribedFixUsesUpstreamFixFiles(t *testing.T) {
	root, _ := writeTestReachableLedger(t, upstreamLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-112623", Component: "WebKit", UpstreamFixFiles: []string{"Source/JavaScriptCore/wasm/WasmCalleeGroup.cpp"}}
	fix, reason := DeriveAppleCVEPrescribedFix(row, root)
	if reason != "" || fix.MatchKey != "webkit-jsc-wasm-tierup:retired-callee-repatch-uaf" {
		t.Fatalf("fix=%+v reason=%q", fix, reason)
	}
}

func TestDeriveAppleCVEPrescribedFixUpstreamSubsystemWithoutLaneSurfaces(t *testing.T) {
	root, _ := writeTestReachableLedger(t, upstreamLedger)
	row := AppleCVEMatrixRow{CVEID: "CVE-2026-1", Component: "WebKit", UpstreamFixFiles: []string{"Source/WebGPU/Shaders/Compiler.cpp"}}
	if fix, reason := DeriveAppleCVEPrescribedFix(row, root); reason != AppleCVEAppleObligationUnresolved || fix.MatchKey != "" {
		t.Fatalf("fix=%+v reason=%q, want unresolved", fix, reason)
	}
}

func TestResolveUpstreamFixCommitRejectsAtMainCommitNumber(t *testing.T) {
	commits := []UpstreamFixCommit{
		{SHA: "b5656aec9316", Message: "Other fix\nCanonical link: https://commits.webkit.org/323265@main"},
		{SHA: "d2b97df3e4b8", Message: "[JSC] Reuse retired BBQCallee\nhttps://bugs.webkit.org/show_bug.cgi?id=323265"},
	}
	c, ok := ResolveUpstreamFixCommit("323265", commits)
	if !ok || c.SHA != "d2b97df3e4b8" {
		t.Fatalf("got %+v ok=%v", c, ok)
	}
	if _, ok := ResolveUpstreamFixCommit("323265", commits[:1]); ok {
		t.Fatal("@main-only commit accepted")
	}
	if _, ok := ResolveUpstreamFixCommit("32326", commits[1:]); ok {
		t.Fatal("prefix id accepted")
	}
}

func TestAppleCVEUpstreamFixFilesPersistAcrossReupsert(t *testing.T) {
	ctx := context.Background()
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	mk := func(id string) AppleCVEMatrixRow {
		return AppleCVEMatrixRow{CVEID: id, AdvisoryURL: "https://support.apple.com/x", Product: "macOS", Version: "27", Component: "WebKit", Impact: "i", Status: "needs-diff"}
	}
	for _, id := range []string{"CVE-2026-1", "CVE-2026-2"} {
		if err := store.UpsertMatrixRow(ctx, mk(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetUpstreamFixFiles(ctx, "CVE-2026-1", "WebKit", []string{"Source/JavaScriptCore/wasm/A.cpp", "Source/JavaScriptCore/wasm/A.cpp"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMatrixRow(ctx, mk("CVE-2026-1")); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "macOS"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, r := range rows {
		got[r.CVEID] = r.UpstreamFixFiles
	}
	if len(got["CVE-2026-1"]) != 1 || len(got["CVE-2026-2"]) != 0 {
		t.Fatalf("upstream fix files wrong: %+v", got)
	}
}

func TestSyncUpstreamFixFilesExactIDOnly(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/search/commits"):
			_, _ = w.Write([]byte(`{"items":[{"sha":"bad","commit":{"message":"x https://bugs.webkit.org/show_bug.cgi?id=3232650"}},{"sha":"good","commit":{"message":"fix https://bugs.webkit.org/show_bug.cgi?id=323265\n"}}]}`))
		case strings.HasSuffix(r.URL.Path, "/commits/good"):
			_, _ = w.Write([]byte(`{"files":[{"filename":"Source/JavaScriptCore/wasm/B.cpp"}]}`))
		default:
			http.Error(w, "no", 500)
		}
	}))
	defer srv.Close()
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, id := range []string{"323265", "999"} {
		row := AppleCVEMatrixRow{CVEID: "CVE-" + id, AdvisoryURL: "https://support.apple.com/x", Product: "macOS", Version: "27", Component: "WebKit", Impact: "i", Status: "needs-diff", BugzillaIDs: []string{id}}
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	res, err := store.SyncUpstreamFixFiles(ctx, UpstreamFixSyncOptions{APIBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved != 1 || res.Unresolved != 1 {
		t.Fatalf("unexpected result %+v", res)
	}
	rows, _ := store.Matrix(ctx, AppleCVEQuery{Product: "macOS"})
	for _, r := range rows {
		if r.CVEID == "CVE-323265" && len(r.UpstreamFixFiles) != 1 {
			t.Fatalf("good row files=%v", r.UpstreamFixFiles)
		}
		if r.CVEID == "CVE-999" && len(r.UpstreamFixFiles) != 0 {
			t.Fatalf("bad row got files %v", r.UpstreamFixFiles)
		}
	}
}

func upstreamFixRateStore(t *testing.T, n int) *AppleCVEStore {
	t.Helper()
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("32%04d", i)
		row := AppleCVEMatrixRow{CVEID: "CVE-" + id, AdvisoryURL: "https://support.apple.com/x", Product: "macOS", Version: "27", Component: "WebKit", Impact: "i", Status: "needs-diff", BugzillaIDs: []string{id}}
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

func TestSyncUpstreamFixFilesRateLimitAbortsRunAndSendsToken(t *testing.T) {
	t.Setenv("APPLEWORM_GITHUB_TOKEN", "tok123")
	calls, auth := 0, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		auth = r.Header.Get("Authorization")
		w.Header().Set("X-RateLimit-Remaining", "0")
		http.Error(w, "API rate limit exceeded", 403)
	}))
	defer srv.Close()
	store := upstreamFixRateStore(t, 5)
	res, err := store.SyncUpstreamFixFiles(context.Background(), UpstreamFixSyncOptions{APIBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || res.Considered != 1 || len(res.Errors) != 1 || auth != "Bearer tok123" {
		t.Fatalf("calls=%d res=%+v auth=%q", calls, res, auth)
	}
}

func TestSyncUpstreamFixFilesPlain403ContinuesRun(t *testing.T) {
	t.Setenv("APPLEWORM_GITHUB_TOKEN", "")
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, "forbidden", 403)
	}))
	defer srv.Close()
	store := upstreamFixRateStore(t, 3)
	res, err := store.SyncUpstreamFixFiles(context.Background(), UpstreamFixSyncOptions{APIBase: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || res.Considered != 3 {
		t.Fatalf("calls=%d res=%+v", calls, res)
	}
}
