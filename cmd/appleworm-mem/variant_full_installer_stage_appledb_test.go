package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The swcdn URLs below are TEST FIXTURES only (they mirror what AppleDB records for 14.8.7/23J520). Product
// code must always take the real URL from the live AppleDB lookup.
const (
	appleDBFixtureSwcdnHTTPS = "https://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/InstallAssistant.pkg"
	appleDBFixtureSwcdnHTTP  = "http://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/InstallAssistant.pkg"
)

// Apple publishes every installer package as <product>-A_<token>/<hash>/InstallAssistant.pkg with its
// <product>.English.dist beside it. The e2e fixtures use the same layout, because the AppleDB route proves
// identity from that sibling distribution file before downloading anything.
const (
	appleDBFixturePkgDir   = "/content/downloads/61/03/122-77891-A_FIXTURE/8xrsgsownndvprmza1q0cvbsppw3ohtk85"
	appleDBFixturePkgPath  = appleDBFixturePkgDir + "/InstallAssistant.pkg"
	appleDBFixtureDistPath = appleDBFixturePkgDir + "/122-77891.English.dist"
)

// appleDBFixtureDist renders a distribution file the way Apple serves them today (BUILD/VERSION as a plist dict).
func appleDBFixtureDist(version, build string) []byte {
	return []byte("<installer-gui-script minSpecVersion=\"2\">\n    <auxinfo>\n        <dict>\n            <key>BUILD</key>\n" +
		"            <string>" + build + "</string>\n            <key>VERSION</key>\n            <string>" + version +
		"</string>\n        </dict>\n    </auxinfo>\n</installer-gui-script>\n")
}

// Pre-existing full-installer tests drive materializeFullInstallerBuild with fetch=true against catalogs that
// lack the build. With the AppleDB fallback in place they would reach api.appledb.dev. init() in any _test.go
// file runs for the whole package test binary, so this guard keeps every test hermetic: only loopback
// (httptest) AppleDB endpoints are reachable from tests, never the real network.
func init() {
	realRead := fullInstallerAppleDBReadURLFunc
	fullInstallerAppleDBReadURLFunc = func(rawURL string, timeout time.Duration) ([]byte, error) {
		u, err := url.Parse(rawURL)
		if err != nil || !appleDBTestLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("appledb lookup blocked in tests: %q is not a loopback httptest endpoint", rawURL)
		}
		return realRead(rawURL, timeout)
	}
}

func appleDBTestLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// appleDBFixtureServer is an httptest server that records every request so tests can assert which endpoints
// the stage did (or did not) touch.
type appleDBFixtureServer struct {
	*httptest.Server
	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	hits     []string
}

func newAppleDBFixtureServer(t *testing.T) *appleDBFixtureServer {
	t.Helper()
	fx := &appleDBFixtureServer{handlers: map[string]http.HandlerFunc{}}
	fx.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		fx.hits = append(fx.hits, r.Method+" "+r.URL.Path)
		h := fx.handlers[r.URL.Path]
		fx.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(fx.Close)
	return fx
}

func (fx *appleDBFixtureServer) handle(path string, h http.HandlerFunc) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.handlers[path] = h
}

func (fx *appleDBFixtureServer) serveBytes(path string, body []byte) {
	fx.handle(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

func (fx *appleDBFixtureServer) serveFile(path, file string) {
	fx.handle(path, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, file) })
}

func (fx *appleDBFixtureServer) requests(method, path string) int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	n := 0
	for _, hit := range fx.hits {
		if hit == method+" "+path {
			n++
		}
	}
	return n
}

func (fx *appleDBFixtureServer) totalRequests() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return len(fx.hits)
}

func appleDBLinkFixture(rawURL string, active bool) map[string]any {
	return map[string]any{"url": rawURL, "preferred": active, "active": active}
}

func appleDBSourceWithLinks(size int64, links ...map[string]any) map[string]any {
	return map[string]any{"type": "installassistant", "size": size, "hashes": map[string]any{"sha1": "0000"}, "links": links}
}

func appleDBFixtureInstallAssistant(size int64, urls ...string) map[string]any {
	links := make([]map[string]any, 0, len(urls))
	for i, u := range urls {
		links = append(links, appleDBLinkFixture(u, true))
		links[i]["preferred"] = i == 0
	}
	return appleDBSourceWithLinks(size, links...)
}

func appleDBOTASource() map[string]any {
	return map[string]any{
		"type": "ota", "size": 6500947694,
		"links": []map[string]any{appleDBLinkFixture("https://updates.cdn-apple.com/fixture/ota.zip", true)},
	}
}

func appleDBRecordJSON(t *testing.T, version, build string, sources ...map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"osStr": "macOS", "version": version, "build": build, "uniqueBuild": build, "sources": sources,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func appleDBFetchFixture(body []byte) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { return body, nil }
}

// ---------------------------------------------------------------------------------------------------------
// appleDBInstallAssistantURL: lookup, selection and typed errors (hermetic: fixture fetchers + httptest).
// ---------------------------------------------------------------------------------------------------------

func TestAppleDBInstallAssistantURLResolvesBuildAbsentFromSucatalog(t *testing.T) {
	srv := newAppleDBFixtureServer(t)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", srv.URL+"/ios/macOS")
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520",
		appleDBFixtureInstallAssistant(13656161186, appleDBFixtureSwcdnHTTPS, appleDBFixtureSwcdnHTTP), appleDBOTASource()))

	// The live sucatalog fixture only lists a different build, so the demanded one is a typed catalog miss.
	catalog := []byte(`{"Products":{"142-00000":{
		"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"x"}},
		"Distributions":{"English":"https://example.invalid/142-00000.English.dist"},
		"Packages":[{"URL":"https://example.invalid/InstallAssistant.pkg","Size":1}]}}}`)
	_, err := resolveFullInstallerCatalogPackage(catalog, "14.8.7", "23J520", "", func(string) ([]byte, error) {
		return []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`), nil
	})
	if !errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("sucatalog without the build must be a typed catalog miss, got %v", err)
	}
	if !strings.Contains(err.Error(), "catalog has no InstallAssistant.pkg for 14.8.7/23J520") {
		t.Fatalf("catalog-miss text changed (operators and the legacy classifier read it): %v", err)
	}

	got, err := appleDBInstallAssistantURL("14.8.7", "23J520", func(rawURL string) ([]byte, error) {
		return readFullInstallerURL(rawURL, 5*time.Second)
	})
	if err != nil {
		t.Fatalf("appleDBInstallAssistantURL: %v", err)
	}
	if got != appleDBFixtureSwcdnHTTPS {
		t.Fatalf("resolved %q, want the https swcdn URL from the AppleDB record", got)
	}
	if n := srv.requests("GET", "/ios/macOS;23J520.json"); n != 1 || srv.totalRequests() != 1 {
		t.Fatalf("expected exactly one GET <base>;<build>.json, hits=%v", srv.hits)
	}
}

func TestAppleDBInstallAssistantURLPrefersHTTPSAndSkipsInactiveLinks(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	cases := []struct {
		name    string
		sources []map[string]any
		want    string
	}{
		{"https-listed-second", []map[string]any{appleDBFixtureInstallAssistant(1, appleDBFixtureSwcdnHTTP, appleDBFixtureSwcdnHTTPS)}, appleDBFixtureSwcdnHTTPS},
		{"https-listed-first", []map[string]any{appleDBFixtureInstallAssistant(1, appleDBFixtureSwcdnHTTPS, appleDBFixtureSwcdnHTTP)}, appleDBFixtureSwcdnHTTPS},
		{"http-only-is-still-usable", []map[string]any{appleDBFixtureInstallAssistant(1, appleDBFixtureSwcdnHTTP)}, appleDBFixtureSwcdnHTTP},
		{"inactive-https-is-skipped", []map[string]any{appleDBSourceWithLinks(1,
			appleDBLinkFixture(appleDBFixtureSwcdnHTTPS, false), appleDBLinkFixture(appleDBFixtureSwcdnHTTP, true))}, appleDBFixtureSwcdnHTTP},
		{"installassistant-after-ota", []map[string]any{appleDBOTASource(), appleDBFixtureInstallAssistant(1, appleDBFixtureSwcdnHTTPS)}, appleDBFixtureSwcdnHTTPS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := appleDBInstallAssistantURL("14.8.7", "23J520", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J520", c.sources...)))
			if err != nil || got != c.want {
				t.Fatalf("got %q err=%v, want %q", got, err, c.want)
			}
		})
	}
}

func TestAppleDBInstallAssistantURLTypedErrors(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	ia := appleDBFixtureInstallAssistant(13656161186, appleDBFixtureSwcdnHTTPS)
	cases := []struct {
		name  string
		fetch func(string) ([]byte, error)
		want  error
	}{
		{"only-ota-sources", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J520", appleDBOTASource())), errAppleDBNoInstallAssistant},
		{"no-sources-at-all", appleDBFetchFixture([]byte(`{"osStr":"macOS","version":"14.8.7","build":"23J520"}`)), errAppleDBNoInstallAssistant},
		{"installassistant-without-links", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J520", appleDBSourceWithLinks(1))), errAppleDBNoInstallAssistant},
		{"only-inactive-links", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J520",
			appleDBSourceWithLinks(1, appleDBLinkFixture(appleDBFixtureSwcdnHTTPS, false)))), errAppleDBNoInstallAssistant},
		{"non-http-link", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J520",
			appleDBFixtureInstallAssistant(1, "ftp://swcdn.apple.com/InstallAssistant.pkg"))), errAppleDBNoInstallAssistant},
		{"record-for-another-build", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.7", "23J999", ia)), errAppleDBIdentityMismatch},
		{"record-for-another-version", appleDBFetchFixture(appleDBRecordJSON(t, "14.8.6", "23J520", ia)), errAppleDBIdentityMismatch},
		{"record-for-another-os", appleDBFetchFixture([]byte(`{"osStr":"iOS","version":"14.8.7","build":"23J520","sources":[]}`)), errAppleDBIdentityMismatch},
		{"record-without-build", appleDBFetchFixture([]byte(`{"osStr":"macOS","version":"14.8.7","sources":[]}`)), errAppleDBIdentityMismatch},
		{"transport-failure", func(string) ([]byte, error) { return nil, errors.New("connection refused") }, errAppleDBLookupFailed},
		{"not-json", appleDBFetchFixture([]byte("<html>502 Bad Gateway</html>")), errAppleDBLookupFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := appleDBInstallAssistantURL("14.8.7", "23J520", c.fetch)
			if err == nil {
				t.Fatalf("silent success returned %q, want typed error %v", got, c.want)
			}
			if got != "" {
				t.Fatalf("error path leaked a URL %q", got)
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("err=%v, want errors.Is %v", err, c.want)
			}
		})
	}
}

func TestAppleDBInstallAssistantURLHTTPNotFoundIsLookupFailure(t *testing.T) {
	srv := newAppleDBFixtureServer(t)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", srv.URL+"/ios/macOS")
	_, err := appleDBInstallAssistantURL("14.8.7", "99Z999", func(rawURL string) ([]byte, error) {
		return fullInstallerAppleDBReadURLFunc(rawURL, 5*time.Second)
	})
	if !errors.Is(err, errAppleDBLookupFailed) || !strings.Contains(err.Error(), "404") {
		t.Fatalf("an unknown build must be a typed lookup failure naming the 404, got %v", err)
	}
}

func TestAppleDBInstallAssistantURLBaseFromEnvAndDefault(t *testing.T) {
	var asked string
	record := func(rawURL string) ([]byte, error) { asked = rawURL; return nil, errors.New("offline") }

	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	_, _ = appleDBInstallAssistantURL("14.8.7", "23J520", record)
	if want := "https://api.appledb.dev/ios/macOS;23J520.json"; asked != want {
		t.Fatalf("default lookup %q, want %q", asked, want)
	}

	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", " https://mirror.fixture.test/ios/macOS/ ")
	_, _ = appleDBInstallAssistantURL("14.8.7", "23J520", record)
	if want := "https://mirror.fixture.test/ios/macOS;23J520.json"; asked != want {
		t.Fatalf("env-override lookup %q, want %q", asked, want)
	}
}

func TestAppleDBInstallAssistantURLRejectsMalformedBuildWithoutFetching(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	for _, build := range []string{"", "23J520/../../x", "23J520?x=1", "23J 520", "23J520;evil"} {
		_, err := appleDBInstallAssistantURL("14.8.7", build, func(rawURL string) ([]byte, error) {
			t.Fatalf("build %q must be rejected before any request, fetched %s", build, rawURL)
			return nil, nil
		})
		if !errors.Is(err, errAppleDBLookupFailed) {
			t.Fatalf("build %q: err=%v, want typed lookup failure", build, err)
		}
	}
}

func TestFullInstallerAppleDBDownloadHostTrust(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	for _, ok := range []string{appleDBFixtureSwcdnHTTPS, appleDBFixtureSwcdnHTTP, "https://updates.cdn-apple.com/x.pkg", "https://apple.com/x.pkg"} {
		if !fullInstallerAppleDBDownloadHostTrusted(ok) {
			t.Errorf("Apple-operated host %q must be trusted", ok)
		}
	}
	for _, bad := range []string{
		"https://evilapple.com/x.pkg", "https://swcdn.apple.com.evil.test/x.pkg", "https://swcdn.apple.com@evil.test/x.pkg",
		"https://api.appledb.dev/x.pkg", "ftp://swcdn.apple.com/x.pkg", "file:///tmp/x.pkg", "swcdn.apple.com/x.pkg", "",
	} {
		if fullInstallerAppleDBDownloadHostTrusted(bad) {
			t.Errorf("host %q must NOT be trusted for a multi-GB package download", bad)
		}
	}
	// An operator who points the lookup at their own mirror vouches for that mirror's host only.
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "http://127.0.0.1:9/ios/macOS")
	if !fullInstallerAppleDBDownloadHostTrusted("http://127.0.0.1:9/dl/x.pkg") {
		t.Error("the operator-configured mirror host must be trusted")
	}
	if fullInstallerAppleDBDownloadHostTrusted("https://evil.test/x.pkg") {
		t.Error("a mirror override must not widen trust to other hosts")
	}
	// Spelling out the built-in default is not a mirror: AppleDB's own host must never serve the package.
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", appleDBDefaultBaseURL)
	if fullInstallerAppleDBDownloadHostTrusted("https://api.appledb.dev/dl/x.pkg") {
		t.Error("explicitly configuring the default AppleDB URL must not make api.appledb.dev a trusted download host")
	}
}

// fullInstallerWordingDriftError unwraps to its cause but prints text no legacy classifier rule matches.
type fullInstallerWordingDriftError struct{ cause error }

func (e fullInstallerWordingDriftError) Error() string { return "the sucatalog lacks the build" }
func (e fullInstallerWordingDriftError) Unwrap() error { return e.cause }

func TestFullInstallerClassifiesTypedCatalogMissAndTaggedReasons(t *testing.T) {
	miss := fmt.Errorf("%w for 14.8.7/23J520; appledb installassistant fallback: %w", errFullInstallerCatalogMiss, errAppleDBLookupFailed)
	if got := classifyFullInstallerStageError(miss); got != "catalog-miss" {
		t.Fatalf("catalog miss enriched with the AppleDB outcome classified %q, want catalog-miss", got)
	}
	tagged := &fullInstallerReasonError{reason: "package-expand-failed", err: errors.New("wording that no legacy text rule would match")}
	if got := classifyFullInstallerStageError(fmt.Errorf("wrapped: %w", tagged)); got != "package-expand-failed" {
		t.Fatalf("tagged reason lost through wrapping: %q", got)
	}
	// The typed verdict must not depend on wording: an error whose text no legacy rule recognises, but whose
	// chain holds the catalog-miss sentinel, still classifies as a catalog miss.
	drifted := fullInstallerWordingDriftError{errFullInstallerCatalogMiss}
	if got := classifyFullInstallerStageError(fmt.Errorf("wrapped: %w", drifted)); got != "catalog-miss" {
		t.Fatalf("catalog miss with drifted wording classified %q, want catalog-miss", got)
	}
	// Legacy text classification still applies to untyped errors.
	if got := classifyFullInstallerStageError(errors.New("catalog has no InstallAssistant.pkg for 1/2")); got != "catalog-miss" {
		t.Fatalf("legacy text classification regressed: %q", got)
	}
}

// ---------------------------------------------------------------------------------------------------------
// materializeFullInstallerBuild / runVariantFullInstallerStage end to end with a REAL tiny .pkg served by
// httptest and expanded by the real pkgutil. No real network, no softwareupdate.
// ---------------------------------------------------------------------------------------------------------

// writeFakeInstallerAppWithInputs writes an "Install macOS" app whose SharedSupport carries the dyld cache and
// kernelcache inputs the stage copies out, so the unmodified materialize path runs for real.
func writeFakeInstallerAppWithInputs(t *testing.T, app, platformVersion, platformBuild string) {
	t.Helper()
	writeFakeInstallerApp(t, app, platformVersion, platformBuild, true)
	shared := filepath.Join(app, "Contents", "SharedSupport")
	dyldDir := filepath.Join(shared, "System", "Library", "dyld")
	kernelDir := filepath.Join(shared, "System", "Library", "KernelCollections")
	for _, dir := range []string{dyldDir, kernelDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dyldDir, "dyld_shared_cache_arm64e"), []byte("cache-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	kernelHeader := []byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}
	if err := os.WriteFile(filepath.Join(kernelDir, "BootKernelExtensions.kc"), kernelHeader, 0o644); err != nil {
		t.Fatal(err)
	}
}

// buildFakePkg wraps root into a flat .pkg with the real pkgbuild, so the unmodified download and
// pkgutil --expand-full paths run for real. It returns the package path and size.
func buildFakePkg(t *testing.T, root string) (string, int64) {
	t.Helper()
	if _, err := exec.LookPath("pkgbuild"); err != nil {
		t.Skip("pkgbuild unavailable")
	}
	if _, err := os.Stat("/usr/sbin/pkgutil"); err != nil {
		t.Skip("pkgutil unavailable")
	}
	out := filepath.Join(t.TempDir(), "InstallAssistant.pkg")
	if b, err := exec.Command("pkgbuild", "--root", root, "--identifier", "test.appleworm.fake-installer", "--install-location", "/", out).CombinedOutput(); err != nil {
		t.Skipf("pkgbuild failed (%v): %s", err, b)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	return out, info.Size()
}

// buildFakeInstallerPkg builds a package whose payload is an "Install macOS Fake.app" for platformVersion/Build.
func buildFakeInstallerPkg(t *testing.T, platformVersion, platformBuild string) (string, int64) {
	t.Helper()
	root := t.TempDir()
	writeFakeInstallerAppWithInputs(t, filepath.Join(root, "Applications", "Install macOS Fake.app"), platformVersion, platformBuild)
	return buildFakePkg(t, root)
}

// setupAppleDBStaging isolates the host (no real installer apps, no product metadata), points the sucatalog at
// an empty fixture and the AppleDB lookup at a fresh httptest server.
func setupAppleDBStaging(t *testing.T) (*appleDBFixtureServer, fullInstallerStageOptions) {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	t.Setenv("HOME", home)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APP_DIRS", filepath.Join(home, "Applications"))
	t.Setenv("APPLEWORM_FULL_INSTALLER_ROOT", "")
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "")
	t.Setenv("APPLEWORM_FULL_INSTALLER_PRODUCT_METADATA", filepath.Join(tmp, "no-product-metadata.plist"))
	catalog := filepath.Join(tmp, "catalog.json")
	if err := os.WriteFile(catalog, []byte(`{"Products":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalog)
	srv := newAppleDBFixtureServer(t)
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", srv.URL+"/ios/macOS")
	srv.serveBytes(appleDBFixtureDistPath, appleDBFixtureDist("14.8.7", "23J520"))
	return srv, fullInstallerStageOptions{
		workDir:   filepath.Join(tmp, "work", "variant-diff"),
		kernelDir: filepath.Join(tmp, "work", "variant-kernel"),
		cacheDir:  filepath.Join(tmp, "work", "full-installers"),
		fetch:     true,
		timeout:   time.Minute,
		minFreeGB: 1,
		freeGB:    100,
	}
}

func forbidSoftwareUpdate(t *testing.T) {
	t.Helper()
	old := fetchFullInstallerFunc
	fetchFullInstallerFunc = func(version string, timeout time.Duration) error {
		t.Errorf("softwareupdate --fetch-full-installer must not run here (version %s)", version)
		return errors.New("softwareupdate fetch failed: forbidden in this test")
	}
	t.Cleanup(func() { fetchFullInstallerFunc = old })
}

var fullInstallerAppleDBDemand = fullInstallerStageDemand{requiredInputs: map[string]bool{"dyld": true, "kernelcache": true}}

func TestFullInstallerStagesBuildAbsentFromSucatalogViaAppleDB(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	// The real 14.8.7/23J520 package ships an installer app whose Info.plist says DTPlatformVersion=14.8 and
	// DTPlatformBuild=23J519 (SDK values, not the OS build). Identity must come from Apple's distribution file,
	// never from those plist keys, or every genuine package would be rejected.
	pkg, size := buildFakeInstallerPkg(t, "14.8", "23J519")
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520",
		appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
	srv.serveFile(appleDBFixturePkgPath, pkg)
	forbidSoftwareUpdate(t)

	got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err != nil {
		t.Fatalf("a superseded build served by AppleDB must stage: %v", err)
	}
	if got.fetchSource != fullInstallerFetchSourceAppleDB || string(got.fetchSource) != "appledb-installassistant" {
		t.Fatalf("provenance fetchSource=%q, want appledb-installassistant", got.fetchSource)
	}
	if !got.dyld || !got.kernel {
		t.Fatalf("dyld/kernel not staged: %+v", got)
	}
	// SAME staging path the catalog route uses: <cache-dir>/<build>/InstallAssistant.pkg, size validated.
	cached := filepath.Join(opts.cacheDir, "23J520", "InstallAssistant.pkg")
	if info, statErr := os.Stat(cached); statErr != nil || info.Size() != size {
		t.Fatalf("package not cached at the shared staging path %s: %v", cached, statErr)
	}
	if _, statErr := os.Stat(filepath.Join(opts.cacheDir, "23J520", "expanded")); !os.IsNotExist(statErr) {
		t.Fatalf("expanded installer root must be cleaned after staging, stat err=%v", statErr)
	}
	staged := filepath.Join(opts.workDir, "new", "23J520__MacOS", "dyld_shared_cache_arm64e")
	if _, statErr := os.Stat(staged); statErr != nil {
		t.Fatalf("dyld cache not staged at %s: %v", staged, statErr)
	}
	if n := srv.requests("GET", appleDBFixturePkgPath); n != 1 {
		t.Fatalf("package fetched %d times, want 1; hits=%v", n, srv.hits)
	}
}

func TestFullInstallerCatalogRouteIsUnchangedAndSkipsAppleDB(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	pkg, size := buildFakeInstallerPkg(t, "15.8", "24H23")
	srv.serveFile("/cat/InstallAssistant.pkg", pkg)
	srv.serveBytes("/cat/142-00000.English.dist", []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`))
	catalog := fmt.Sprintf(`{"Products":{"142-00000":{
		"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"x"}},
		"Distributions":{"English":"%s/cat/142-00000.English.dist"},
		"Packages":[{"URL":"%s/cat/InstallAssistant.pkg","Size":%d}]}}}`, srv.URL, srv.URL, size)
	catalogPath := filepath.Join(t.TempDir(), "live-sucatalog.json")
	if err := os.WriteFile(catalogPath, []byte(catalog), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalogPath)
	forbidSoftwareUpdate(t)

	got, err := materializeFullInstallerBuild(opts, "15.8", "24H23", fullInstallerAppleDBDemand)
	if err != nil {
		t.Fatalf("catalog route regressed: %v", err)
	}
	if got.fetchSource != fullInstallerFetchSourceCatalog || !got.dyld || !got.kernel {
		t.Fatalf("catalog route result %+v, want fetchSource=catalog with dyld+kernel", got)
	}
	if info, statErr := os.Stat(filepath.Join(opts.cacheDir, "24H23", "InstallAssistant.pkg")); statErr != nil || info.Size() != size {
		t.Fatalf("catalog route no longer stages at <cache-dir>/<build>/InstallAssistant.pkg: %v", statErr)
	}
	if n := srv.requests("GET", "/ios/macOS;24H23.json"); n != 0 {
		t.Fatalf("AppleDB must not be consulted when the sucatalog serves the build, hits=%v", srv.hits)
	}
}

func TestFullInstallerBuildAbsentFromSucatalogAndAppleDBIsTypedBlocked(t *testing.T) {
	srv, opts := setupAppleDBStaging(t) // AppleDB fixture answers 404 for every build
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")

	got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatalf("a build served by neither sucatalog nor AppleDB must not report success: %+v", got)
	}
	if !errors.Is(err, errFullInstallerCatalogMiss) || !errors.Is(err, errAppleDBLookupFailed) {
		t.Fatalf("error must carry both typed verdicts (catalog miss + AppleDB lookup), got %v", err)
	}
	if reason := classifyFullInstallerStageError(err); reason != "catalog-miss" {
		t.Fatalf("classified %q, want catalog-miss (a source blocker)", reason)
	}
	if got.dyld || got.kernel || got.fetchSource != "" {
		t.Fatalf("blocked build produced a stage result: %+v", got)
	}
	if n := srv.requests("GET", "/ios/macOS;23J520.json"); n != 1 {
		t.Fatalf("AppleDB asked %d times, want 1; hits=%v", n, srv.hits)
	}
}

func TestFullInstallerStageReportsBuildAbsentFromBothAsBlocked(t *testing.T) {
	_, opts := setupAppleDBStaging(t)
	tmp := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
	manifest := filepath.Join(tmp, "targets.json")
	if err := os.WriteFile(manifest, []byte(`[{"version":"14.8.7","build":"23J520","source_type":"full-installer","installassistant_version":"14.8.7"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.platform, opts.manifest, opts.all, opts.limit = "macos", manifest, true, 1
	var runErr error
	out := captureStdout(t, func() { runErr = runVariantFullInstallerStage(opts) })
	if runErr == nil {
		t.Fatalf("blocked build must fail the stage pass, output=%s", out)
	}
	if !strings.Contains(out, "BLOCKED_FULL_INSTALLER: 14.8.7/23J520 reason=catalog-miss") || strings.Contains(out, "STAGED_FULL_INSTALLER") {
		t.Fatalf("expected a typed catalog-miss block and no staging, output=%s", out)
	}
}

func TestFullInstallerAppleDBRouteUnusableKeepsCatalogMiss(t *testing.T) {
	pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
	const pkgPath = appleDBFixturePkgPath
	cases := []struct {
		name  string
		setup func(t *testing.T, srv *appleDBFixtureServer)
		want  error
		hint  string
	}{
		{"appledb-has-no-record", func(t *testing.T, srv *appleDBFixtureServer) {}, errAppleDBLookupFailed, "404"},
		{"only-ota-source", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBOTASource()))
		}, errAppleDBNoInstallAssistant, "installassistant"},
		{"record-for-another-build", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J999", appleDBFixtureInstallAssistant(size, srv.URL+pkgPath)))
		}, errAppleDBIdentityMismatch, "23J999"},
		{"record-without-size", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(0, srv.URL+pkgPath)))
			// HEAD-hostile CDN: the preflight cannot compare sizes, so only the recorded-size guard stands
			// between a size-less record and an unchecked multi-GB download with no disk preflight.
			srv.handle(pkgPath, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					http.Error(w, "HEAD not supported", http.StatusMethodNotAllowed)
					return
				}
				http.ServeFile(w, r, pkg)
			})
		}, errAppleDBPackageUnavailable, "size"},
		{"non-apple-download-host", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520",
				appleDBFixtureInstallAssistant(size, "https://evil.fixture.test/InstallAssistant.pkg")))
		}, errAppleDBNoInstallAssistant, "evil.fixture.test"},
		{"package-no-longer-served", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+pkgPath)))
			// no handler for pkgPath: the CDN answers 404
		}, errAppleDBPackageUnavailable, "404"},
		{"cdn-size-differs-from-appledb", func(t *testing.T, srv *appleDBFixtureServer) {
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size+1, srv.URL+pkgPath)))
			srv.serveFile(pkgPath, pkg)
		}, errAppleDBPackageUnavailable, "size"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, opts := setupAppleDBStaging(t)
			t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
			c.setup(t, srv)
			_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
			if err == nil {
				t.Fatal("unusable AppleDB route must not report success")
			}
			if !errors.Is(err, errFullInstallerCatalogMiss) || !errors.Is(err, c.want) {
				t.Fatalf("err must carry catalog-miss and %v, got %v", c.want, err)
			}
			if !strings.Contains(err.Error(), c.hint) {
				t.Fatalf("operator detail %q missing from %v", c.hint, err)
			}
			if got := classifyFullInstallerStageError(err); got != "catalog-miss" {
				t.Fatalf("classified %q, want catalog-miss so the source blocker TTL applies", got)
			}
			if n := srv.requests("GET", pkgPath); n != 0 {
				t.Fatalf("package body downloaded %d times although the route was unusable", n)
			}
			if _, statErr := os.Stat(filepath.Join(opts.cacheDir, "23J520", "InstallAssistant.pkg")); !os.IsNotExist(statErr) {
				t.Fatalf("no package may be cached when the route is unusable, stat err=%v", statErr)
			}
		})
	}
}

func TestFullInstallerAppleDBTruncatedDownloadFailsTypedWithoutSoftwareUpdate(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
	body, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
	srv.handle(appleDBFixturePkgPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(body))) // HEAD preflight sees the full size ...
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body[:len(body)/2]) // ... but the GET dies halfway
	})
	forbidSoftwareUpdate(t)

	_, err = materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatal("a truncated multi-GB download must never report success")
	}
	if reason := classifyFullInstallerStageError(err); reason != "package-download-failed" {
		t.Fatalf("classified %q, want package-download-failed; err=%v", reason, err)
	}
	if errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("a routed staging failure must replace the catalog-miss verdict, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(opts.cacheDir, "23J520", "InstallAssistant.pkg")); !os.IsNotExist(statErr) {
		t.Fatalf("partial download must not be promoted to the cache, stat err=%v", statErr)
	}
}

func TestFullInstallerAppleDBFallbackIsGatedByFetchOptIn(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
	srv.serveFile(appleDBFixturePkgPath, pkg)
	forbidSoftwareUpdate(t)
	opts.fetch = false // -no-fetch

	_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatal("without -fetch and without a local installer the build cannot stage")
	}
	if n := srv.totalRequests(); n != 0 {
		t.Fatalf("-no-fetch must not touch AppleDB or the CDN, hits=%v", srv.hits)
	}
}

func TestFullInstallerAppleDBNotConsultedWhenCatalogFetchItselfFails(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", filepath.Join(t.TempDir(), "does-not-exist.json"))
	called := 0
	old := fetchFullInstallerFunc
	fetchFullInstallerFunc = func(version string, timeout time.Duration) error {
		called++
		return errors.New("softwareupdate fetch failed: stubbed")
	}
	t.Cleanup(func() { fetchFullInstallerFunc = old })

	_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatal("expected the softwareupdate fallback failure")
	}
	if called != 1 {
		t.Fatalf("softwareupdate fallback ran %d times, want 1 (catalog-fetch failures keep the legacy fallback)", called)
	}
	if n := srv.totalRequests(); n != 0 {
		t.Fatalf("a catalog fetch failure is not a catalog miss; AppleDB must not be consulted, hits=%v", srv.hits)
	}
	if reason := classifyFullInstallerStageError(err); reason != "softwareupdate-fetch" {
		t.Fatalf("classified %q, want softwareupdate-fetch", reason)
	}
}

func TestFullInstallerStageSummaryRecordsAppleDBProvenance(t *testing.T) {
	for _, jsonOut := range []bool{false, true} {
		t.Run(fmt.Sprintf("json=%t", jsonOut), func(t *testing.T) {
			srv, opts := setupAppleDBStaging(t)
			pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
			srv.serveFile(appleDBFixturePkgPath, pkg)
			forbidSoftwareUpdate(t)
			tmp := t.TempDir()
			old, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chdir(tmp); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chdir(old) })
			manifest := filepath.Join(tmp, "targets.json")
			if err := os.WriteFile(manifest, []byte(`[{"version":"14.8.7","build":"23J520","source_type":"full-installer","installassistant_version":"14.8.7"}]`), 0o644); err != nil {
				t.Fatal(err)
			}
			opts.platform, opts.manifest, opts.all, opts.limit, opts.jsonOut = "macos", manifest, true, 1, jsonOut
			var runErr error
			out := captureStdout(t, func() { runErr = runVariantFullInstallerStage(opts) })
			if runErr != nil {
				t.Fatalf("stage pass failed: %v\n%s", runErr, out)
			}
			if jsonOut {
				var doc struct {
					Staged        []string          `json:"staged"`
					StagedSources map[string]string `json:"staged_sources"`
				}
				if err := json.Unmarshal([]byte(out), &doc); err != nil {
					t.Fatalf("summary is not JSON: %v\n%s", err, out)
				}
				if len(doc.Staged) != 1 || doc.StagedSources["23J520"] != "appledb-installassistant" {
					t.Fatalf("JSON summary lacks typed provenance: %+v", doc)
				}
				return
			}
			if !strings.Contains(out, "STAGED_FULL_INSTALLER: 23J520") {
				t.Fatalf("build not reported staged:\n%s", out)
			}
			if !strings.Contains(out, "FULL_INSTALLER_SOURCE: 23J520 source=appledb-installassistant") {
				t.Fatalf("summary lacks structured source=appledb-installassistant line:\n%s", out)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------
// Realistic record shape, preflight robustness, disk ordering, cache reuse and provenance of every route.
// ---------------------------------------------------------------------------------------------------------

// A trimmed copy of what api.appledb.dev serves for 14.8.7/23J520: unknown keys, device lists, a second http
// link, and OTA sources (one with prerequisiteBuild) alongside the installassistant source.
const appleDBRealShapeRecord = `{
  "osStr": "macOS", "version": "14.8.7", "build": "23J520", "uniqueBuild": "23J520", "released": "2026-05-11",
  "beta": false, "rc": false, "signed": ["iMac19,1", "Mac14,2"], "deviceMap": ["iMac19,1", "Mac14,2"],
  "sources": [
    {"type": "installassistant", "deviceMap": ["iMac19,1", "Mac14,2"], "hashes": {"sha1": "6a15a3657aba95e1840960009d3ead7c7f597ee9"}, "size": 13656161186,
     "links": [
       {"url": "https://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/InstallAssistant.pkg", "preferred": true, "active": true},
       {"url": "http://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/InstallAssistant.pkg", "preferred": false, "active": true}]},
    {"type": "ota", "deviceMap": ["iMac19,1"], "hashes": {"sha1": "0f55b0aa", "sha2-256": "2fb425d8"}, "size": 13635443294,
     "links": [{"url": "https://updates.cdn-apple.com/2026SpringFCS/patches/122-77724/x/y.zip", "preferred": true, "active": true}]},
    {"type": "ota", "deviceMap": ["iMac19,1"], "prerequisiteBuild": "23J413", "size": 6500947694.0,
     "links": [{"url": "https://updates.cdn-apple.com/2026SpringFCS/patches/122-77725/x/z.zip", "preferred": true, "active": true}]}
  ]
}`

func TestAppleDBInstallAssistantLookupParsesRealRecordShape(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	pkg, err := lookupAppleDBInstallAssistant("14.8.7", "23J520", appleDBFetchFixture([]byte(appleDBRealShapeRecord)))
	if err != nil {
		t.Fatalf("lookupAppleDBInstallAssistant: %v", err)
	}
	if pkg.URL != appleDBFixtureSwcdnHTTPS || pkg.Size != 13656161186 || pkg.Digest != "6a15a3657aba95e1840960009d3ead7c7f597ee9" ||
		pkg.Version != "14.8.7" || pkg.Build != "23J520" {
		t.Fatalf("real-shape record resolved to %+v", pkg)
	}
	// An undecodable NON-installassistant source must not make the installassistant source unreachable.
	poisoned := strings.Replace(appleDBRealShapeRecord, `"size": 6500947694.0`, `"size": "not-a-number", "links": 7`, 1)
	if got, err := appleDBInstallAssistantURL("14.8.7", "23J520", appleDBFetchFixture([]byte(poisoned))); err != nil || got != appleDBFixtureSwcdnHTTPS {
		t.Fatalf("a malformed OTA source broke the installassistant lookup: %q %v", got, err)
	}
}

func TestFullInstallerAppleDBPreflightIsAdvisoryWhenCDNRejectsHEAD(t *testing.T) {
	for _, status := range []int{http.StatusMethodNotAllowed, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv, opts := setupAppleDBStaging(t)
			pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
			srv.handle(appleDBFixturePkgPath, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					http.Error(w, "HEAD not supported here", status)
					return
				}
				http.ServeFile(w, r, pkg)
			})
			forbidSoftwareUpdate(t)

			got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
			if err != nil {
				t.Fatalf("a HEAD-hostile CDN must not become a new failure mode, got %v", err)
			}
			if got.fetchSource != fullInstallerFetchSourceAppleDB || !got.dyld {
				t.Fatalf("staged result %+v", got)
			}
			if srv.requests("HEAD", appleDBFixturePkgPath) != 1 || srv.requests("GET", appleDBFixturePkgPath) != 1 {
				t.Fatalf("expected one HEAD preflight then one GET, hits=%v", srv.hits)
			}
		})
	}
}

func TestFullInstallerAppleDBDiskFloorBlocksBeforeAnyCDNRequest(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	// The record claims the real 13.6GB package, so the floor is minFree(1) + 2*13GB = 27GB.
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(13656161186, srv.URL+appleDBFixturePkgPath)))
	forbidSoftwareUpdate(t)
	opts.freeGB = 20

	_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatal("expected the package disk floor to block")
	}
	if got := classifyFullInstallerStageError(err); got != "disk-floor" {
		t.Fatalf("classified %q, want disk-floor; err=%v", got, err)
	}
	if errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("a disk-floor block must not be reported as a catalog miss: %v", err)
	}
	if srv.requests("HEAD", appleDBFixturePkgPath)+srv.requests("GET", appleDBFixturePkgPath) != 0 {
		t.Fatalf("the CDN was contacted although the disk floor failed, hits=%v", srv.hits)
	}
}

func TestFullInstallerAppleDBReusesCompleteCachedPackage(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	pkg, size := buildFakeInstallerPkg(t, "14.8.7", "23J520")
	cached := filepath.Join(opts.cacheDir, "23J520", "InstallAssistant.pkg")
	if err := os.MkdirAll(filepath.Dir(cached), 0o750); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cached, body, 0o644); err != nil {
		t.Fatal(err)
	}
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
	forbidSoftwareUpdate(t)

	got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err != nil {
		t.Fatalf("staging from a complete cached package: %v", err)
	}
	if got.fetchSource != fullInstallerFetchSourceAppleDB || !got.dyld || !got.kernel {
		t.Fatalf("staged result %+v", got)
	}
	if srv.requests("HEAD", appleDBFixturePkgPath)+srv.requests("GET", appleDBFixturePkgPath) != 0 {
		t.Fatalf("a complete cached package must not be fetched again, hits=%v", srv.hits)
	}
}

func TestFullInstallerCatalogServedBuildWithFailedDownloadDoesNotConsultAppleDB(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	srv.serveBytes("/cat/142-00000.English.dist", []byte(`<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`))
	// The sucatalog lists the build, but the package URL it names answers 404 (no handler registered).
	catalog := fmt.Sprintf(`{"Products":{"142-00000":{
		"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"x"}},
		"Distributions":{"English":"%s/cat/142-00000.English.dist"},
		"Packages":[{"URL":"%s/cat/InstallAssistant.pkg","Size":1234}]}}}`, srv.URL, srv.URL)
	catalogPath := filepath.Join(t.TempDir(), "live-sucatalog.json")
	if err := os.WriteFile(catalogPath, []byte(catalog), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL", catalogPath)
	forbidSoftwareUpdate(t)

	_, err := materializeFullInstallerBuild(opts, "15.8", "24H23", fullInstallerAppleDBDemand)
	if err == nil {
		t.Fatal("expected the catalog package download to fail")
	}
	if got := classifyFullInstallerStageError(err); got != "package-download-failed" {
		t.Fatalf("classified %q, want package-download-failed; err=%v", got, err)
	}
	if errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("a listed-but-undownloadable build is not a catalog miss: %v", err)
	}
	if n := srv.requests("GET", "/ios/macOS;24H23.json"); n != 0 {
		t.Fatalf("AppleDB must only be consulted on a sucatalog MISS, hits=%v", srv.hits)
	}
}

func TestFullInstallerSoftwareUpdateFallbackStillRunsAfterAppleDBMiss(t *testing.T) {
	srv, opts := setupAppleDBStaging(t) // AppleDB answers 404 for the build
	calls := 0
	old := fetchFullInstallerFunc
	fetchFullInstallerFunc = func(version string, timeout time.Duration) error {
		calls++
		writeFakeInstallerAppWithInputs(t, filepath.Join(os.Getenv("HOME"), "Applications", "Install macOS Fake.app"), "14.8.7", "23J520")
		return nil
	}
	t.Cleanup(func() { fetchFullInstallerFunc = old })

	got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err != nil {
		t.Fatalf("an AppleDB miss must still leave the softwareupdate fallback available: %v", err)
	}
	if calls != 1 {
		t.Fatalf("softwareupdate fallback ran %d times, want 1", calls)
	}
	if got.fetchSource != fullInstallerFetchSourceSoftwareUpdate || !got.dyld || !got.kernel {
		t.Fatalf("staged result %+v, want fetchSource=softwareupdate", got)
	}
	if n := srv.requests("GET", "/ios/macOS;23J520.json"); n != 1 {
		t.Fatalf("AppleDB asked %d times before softwareupdate, want 1; hits=%v", n, srv.hits)
	}
}

func TestFullInstallerLocalInstallerRootRecordsLocalProvenanceAndSkipsFetch(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	writeFakeInstallerAppWithInputs(t, filepath.Join(os.Getenv("HOME"), "Applications", "Install macOS Fake.app"), "14.8.7", "23J520")
	forbidSoftwareUpdate(t)

	got, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if err != nil {
		t.Fatalf("staging from an installer app already on the host: %v", err)
	}
	if got.fetchSource != fullInstallerFetchSourceLocalRoot || !got.dyld || !got.kernel {
		t.Fatalf("staged result %+v, want fetchSource=local-root", got)
	}
	if n := srv.totalRequests(); n != 0 {
		t.Fatalf("a usable local installer must not trigger any fetch, hits=%v", srv.hits)
	}
}

// When every link is rejected the error is all an operator sees in BLOCKED_FULL_INSTALLER, so it must say why.
func TestAppleDBInstallAssistantURLNamesWhyLinksWereRejected(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	record := appleDBRecordJSON(t, "14.8.7", "23J520", appleDBSourceWithLinks(13656161186,
		appleDBLinkFixture("https://swcdn.apple.com/old/InstallAssistant.pkg", false),
		appleDBLinkFixture("ftp://swcdn.apple.com/InstallAssistant.pkg", true),
		appleDBLinkFixture("https://mirror.evil.test/InstallAssistant.pkg", true)))
	_, err := appleDBInstallAssistantURL("14.8.7", "23J520", appleDBFetchFixture(record))
	if !errors.Is(err, errAppleDBNoInstallAssistant) {
		t.Fatalf("err=%v, want errAppleDBNoInstallAssistant", err)
	}
	for _, want := range []string{"1 installassistant source(s)", "inactive=1", "non-http=1", "untrusted-hosts=mirror.evil.test"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("rejection detail lacks %q: %v", want, err)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------
// Identity: proven from Apple's own sibling distribution file BEFORE any multi-GB transfer.
// ---------------------------------------------------------------------------------------------------------

func TestAppleDBDistributionURLDerivedBesideThePackage(t *testing.T) {
	cases := []struct {
		name, pkg, want string
	}{
		{"live-swcdn-https", appleDBFixtureSwcdnHTTPS, "https://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/122-77891.English.dist"},
		{"live-swcdn-http", appleDBFixtureSwcdnHTTP, "http://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/122-77891.English.dist"},
		{"query-and-fragment-dropped", appleDBFixtureSwcdnHTTPS + "?token=1#frag", "https://swcdn.apple.com/content/downloads/61/03/122-77891-A_GYK4YJ2CRM/8xrsgsownndvprmza1q0cvbsppw3ohtk85/122-77891.English.dist"},
		{"mirror-with-port", "http://127.0.0.1:8080" + appleDBFixturePkgPath, "http://127.0.0.1:8080" + appleDBFixtureDistPath},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := appleDBDistributionURL(c.pkg)
			if err != nil || got != c.want {
				t.Fatalf("appleDBDistributionURL(%q) = %q, %v; want %q", c.pkg, got, err, c.want)
			}
		})
	}
	for _, bad := range []string{
		"https://swcdn.apple.com/InstallAssistant.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/InstallAssistant.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/122-77891-A_X/InstallAssistant.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/122-77891-A_X/hash/InstallAssistantAuto.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/12-77891-A_X/hash/InstallAssistant.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/122-77891-A_X/../../evil/InstallAssistant.pkg",
		"https://swcdn.apple.com/content/downloads/61/03/../122-77891-A_X/hash/InstallAssistant.pkg",
		"::not a url::",
	} {
		if got, err := appleDBDistributionURL(bad); err == nil {
			t.Errorf("appleDBDistributionURL(%q) = %q, want an error (identity would be unverifiable)", bad, got)
		}
	}
}

func TestFullInstallerAppleDBIdentityMustMatchBeforeAnythingIsDownloaded(t *testing.T) {
	pkg, size := buildFakeInstallerPkg(t, "14.8", "23J519")
	cases := []struct {
		name  string
		setup func(srv *appleDBFixtureServer)
		want  error
		hint  string
	}{
		{"distribution-declares-another-build", func(srv *appleDBFixtureServer) {
			srv.serveBytes(appleDBFixtureDistPath, appleDBFixtureDist("14.8.6", "23J510"))
		}, errAppleDBIdentityMismatch, "23J510"},
		{"distribution-declares-same-version-other-build", func(srv *appleDBFixtureServer) {
			srv.serveBytes(appleDBFixtureDistPath, appleDBFixtureDist("14.8.7", "23J510"))
		}, errAppleDBIdentityMismatch, "23J510"},
		{"distribution-declares-same-build-other-version", func(srv *appleDBFixtureServer) {
			srv.serveBytes(appleDBFixtureDistPath, appleDBFixtureDist("14.8.6", "23J520"))
		}, errAppleDBIdentityMismatch, "14.8.6"},
		{"distribution-declares-no-identity", func(srv *appleDBFixtureServer) {
			srv.serveBytes(appleDBFixtureDistPath, []byte("<installer-gui-script><title>x</title></installer-gui-script>"))
		}, errAppleDBIdentityMismatch, "distribution declares"},
		{"distribution-not-served", func(srv *appleDBFixtureServer) {
			srv.handle(appleDBFixtureDistPath, http.NotFound)
		}, errAppleDBPackageUnavailable, "404"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, opts := setupAppleDBStaging(t)
			t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
			srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(size, srv.URL+appleDBFixturePkgPath)))
			srv.serveFile(appleDBFixturePkgPath, pkg)
			c.setup(srv)

			_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
			if err == nil {
				t.Fatal("an unproven package identity must not stage")
			}
			if !errors.Is(err, errFullInstallerCatalogMiss) || !errors.Is(err, c.want) {
				t.Fatalf("err must stay a catalog miss and carry %v, got %v", c.want, err)
			}
			if !strings.Contains(err.Error(), c.hint) {
				t.Fatalf("operator detail %q missing from %v", c.hint, err)
			}
			if got := classifyFullInstallerStageError(err); got != "catalog-miss" {
				t.Fatalf("classified %q, want catalog-miss", got)
			}
			if n := srv.requests("HEAD", appleDBFixturePkgPath) + srv.requests("GET", appleDBFixturePkgPath); n != 0 {
				t.Fatalf("the package was contacted %d times although its identity was never proven, hits=%v", n, srv.hits)
			}
			if _, statErr := os.Stat(filepath.Join(opts.cacheDir, "23J520")); !os.IsNotExist(statErr) {
				t.Fatalf("nothing may be cached for an unproven package, stat err=%v", statErr)
			}
		})
	}
}

func TestFullInstallerAppleDBPackageURLWithoutProductDirectoryIsUnverifiable(t *testing.T) {
	srv, opts := setupAppleDBStaging(t)
	t.Setenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK", "0")
	srv.serveBytes("/ios/macOS;23J520.json", appleDBRecordJSON(t, "14.8.7", "23J520", appleDBFixtureInstallAssistant(1234, srv.URL+"/flat/InstallAssistant.pkg")))

	_, err := materializeFullInstallerBuild(opts, "14.8.7", "23J520", fullInstallerAppleDBDemand)
	if !errors.Is(err, errAppleDBPackageUnavailable) || !errors.Is(err, errFullInstallerCatalogMiss) {
		t.Fatalf("a package whose identity cannot be located must be an unusable route, got %v", err)
	}
	if n := srv.requests("HEAD", "/flat/InstallAssistant.pkg") + srv.requests("GET", "/flat/InstallAssistant.pkg"); n != 0 {
		t.Fatalf("the package was contacted without any identity proof, hits=%v", srv.hits)
	}
}

// A field AppleDB shapes unexpectedly must not discard a usable link, and a source that really cannot be read
// must be counted so the operator's blocker text does not claim the source is absent.
func TestAppleDBInstallAssistantLookupToleratesOddFieldShapesAndCountsMalformedSources(t *testing.T) {
	t.Setenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL", "")
	link := `{"url": "` + appleDBFixtureSwcdnHTTPS + `", "preferred": true, "active": true}`
	record := func(source string) []byte {
		return []byte(`{"osStr":"macOS","version":"14.8.7","build":"23J520","sources":[` + source + `]}`)
	}
	for _, c := range []struct {
		name, source string
		wantSize     int64
	}{
		{"hashes-with-non-string-value", `{"type":"installassistant","size":13656161186,"hashes":{"sha1":"abc","crc":5},"links":[` + link + `]}`, 13656161186},
		{"size-as-float-literal", `{"type":"installassistant","size":1.3656161186e10,"links":[` + link + `]}`, 13656161186},
		{"hashes-absent", `{"type":"installassistant","size":7,"links":[` + link + `]}`, 7},
		{"quoted-size", `{"type":"installassistant","size":"13656161186","links":[` + link + `]}`, 13656161186},
		// Anything that is not a positive whole number is NO size, never a truncated one.
		{"fractional-size-is-no-size", `{"type":"installassistant","size":1234.5,"links":[` + link + `]}`, 0},
		{"negative-size-is-no-size", `{"type":"installassistant","size":-5,"links":[` + link + `]}`, 0},
		{"zero-size-is-no-size", `{"type":"installassistant","size":0,"links":[` + link + `]}`, 0},
		{"missing-size-is-no-size", `{"type":"installassistant","links":[` + link + `]}`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg, err := lookupAppleDBInstallAssistant("14.8.7", "23J520", appleDBFetchFixture(record(c.source)))
			if err != nil || pkg.URL != appleDBFixtureSwcdnHTTPS || pkg.Size != c.wantSize {
				t.Fatalf("got %+v err=%v, want the link with size %d", pkg, err, c.wantSize)
			}
		})
	}
	_, err := lookupAppleDBInstallAssistant("14.8.7", "23J520", appleDBFetchFixture(record(`{"type":"installassistant","size":1,"links":"not-a-list"}`)))
	if !errors.Is(err, errAppleDBNoInstallAssistant) {
		t.Fatalf("err=%v, want errAppleDBNoInstallAssistant", err)
	}
	for _, want := range []string{"1 installassistant source(s)", "malformed=1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("a present-but-unreadable source must be reported as such, detail lacks %q: %v", want, err)
		}
	}
}
