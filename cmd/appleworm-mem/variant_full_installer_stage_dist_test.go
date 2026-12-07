package main

import (
	"strings"
	"testing"
)

// Verbatim <auxinfo> + <tags> blocks of the live Software Update distribution files (swcdn, fetched 2026-10-22)
// for 122-77891 (14.8.7/23J520), 142-16670 (26.7/25G229) and 142-16660 (15.8/24H23). Apple serves BUILD and
// VERSION as a plist dict here; the flattened "BUILD x VERSION y" text the resolver originally expected never
// occurs in these files, so no catalog product ever resolved.
const (
	liveDistAuxinfo23J520 = `<auxinfo>
        <dict>
            <key>BUILD</key>
            <string>23J520</string>
            <key>VERSION</key>
            <string>14.8.7</string>
        </dict>
    </auxinfo>
    <tags>
        <tag>SUBUNDLE:com.apple.InstallAssistant.macOSSonoma</tag>
        <tag>CUSTOMER</tag>
    </tags>`
	liveDistAuxinfo25G229 = `<auxinfo>
        <dict>
            <key>BUILD</key>
            <string>25G229</string>
            <key>VERSION</key>
            <string>26.7</string>
        </dict>
    </auxinfo>
    <tags>
        <tag>SUBUNDLE:com.apple.InstallAssistant.macOSTahoe</tag>
        <tag>CUSTOMER</tag>
    </tags>`
	liveDistAuxinfo24H23 = `<auxinfo>
        <dict>
            <key>BUILD</key>
            <string>24H23</string>
            <key>VERSION</key>
            <string>15.8</string>
        </dict>
    </auxinfo>
    <tags>
        <tag>SUBUNDLE:com.apple.InstallAssistant.macOSSequoia</tag>
        <tag>CUSTOMER</tag>
    </tags>`
)

// liveDist wraps an auxinfo block the way the real files do: BuildManifest pkg-refs around it, which mention
// "Build" but are not BUILD/VERSION keys.
func liveDist(auxinfo string) string {
	return `<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>macOS</title>
    <pkg-ref id="BuildManifest.plist" packageIdentifier="com.apple.plist.BuildManifest"/>
    ` + auxinfo + `
    <choices-outline>
        <line choice="InstallAssistantAuto"/>
    </choices-outline>
    <pkg-ref id="BuildManifest.plist" installKBytes="9847" version="23.9.520">BuildManifest.plist</pkg-ref>
</installer-gui-script>
`
}

func TestFullInstallerDistributionIdentityParsesLivePlistDictAuxinfo(t *testing.T) {
	cases := []struct {
		name                   string
		dist                   string
		wantVersion, wantBuild string
	}{
		{"live-23J520", liveDist(liveDistAuxinfo23J520), "14.8.7", "23J520"},
		{"live-25G229", liveDist(liveDistAuxinfo25G229), "26.7", "25G229"},
		{"live-24H23", liveDist(liveDistAuxinfo24H23), "15.8", "24H23"},
		{"version-key-before-build-key", liveDist(`<auxinfo><dict><key>VERSION</key><string>15.7.8</string><key>BUILD</key><string>24G824</string></dict></auxinfo>`), "15.7.8", "24G824"},
		{"padded-string-values", liveDist("<auxinfo>\n<dict>\n<key>BUILD</key>\n<string>\n 23J620 \n</string>\n<key>VERSION</key>\n<string> 14.8.8 </string>\n</dict>\n</auxinfo>"), "14.8.8", "23J620"},
		{"beta-style-build-letters", liveDist(`<auxinfo><dict><key>BUILD</key><string>26A5388g</string><key>VERSION</key><string>27.0</string></dict></auxinfo>`), "27.0", "26A5388g"},
		// The flattened rendering the original tests and fixtures use must keep working.
		{"legacy-flattened-text", `<auxinfo> BUILD 24H23 VERSION 15.8 SUBUNDLE:com.apple.InstallAssistant.macOSSequoia CUSTOMER</auxinfo>`, "15.8", "24H23"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			version, build := parseFullInstallerDistributionIdentity(c.dist)
			if version != c.wantVersion || build != c.wantBuild {
				t.Fatalf("identity = version %q build %q, want version %q build %q", version, build, c.wantVersion, c.wantBuild)
			}
		})
	}
}

func TestFullInstallerDistributionIdentityNeverGuessesPartialOrForeignKeys(t *testing.T) {
	cases := []struct {
		name string
		dist string
	}{
		{"build-without-version", liveDist(`<auxinfo><dict><key>BUILD</key><string>23J520</string></dict></auxinfo>`)},
		{"version-without-build", liveDist(`<auxinfo><dict><key>VERSION</key><string>14.8.7</string></dict></auxinfo>`)},
		{"empty-values", liveDist(`<auxinfo><dict><key>BUILD</key><string></string><key>VERSION</key><string></string></dict></auxinfo>`)},
		{"no-auxinfo-block", `<installer-gui-script><pkg-ref id="BuildManifest.plist" version="23.9.520"/></installer-gui-script>`},
		// BUILD/VERSION keys that sit OUTSIDE <auxinfo> (e.g. in another dict) are not the product identity.
		{"keys-outside-auxinfo", liveDist(`<auxinfo><dict><key>SOMETHING</key><string>x</string></dict></auxinfo>`) +
			`<dict><key>BUILD</key><string>23J520</string><key>VERSION</key><string>14.8.7</string></dict>`},
		// Exactly ONE key outside the block, the other inside: each key must be scoped on its own.
		{"only-build-key-outside-auxinfo", liveDist(`<auxinfo><dict><key>VERSION</key><string>14.8.7</string></dict></auxinfo>`) +
			`<dict><key>BUILD</key><string>23J520</string></dict>`},
		{"only-version-key-outside-auxinfo", liveDist(`<auxinfo><dict><key>BUILD</key><string>23J520</string></dict></auxinfo>`) +
			`<dict><key>VERSION</key><string>14.8.7</string></dict>`},
		{"empty-text", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if version, build := parseFullInstallerDistributionIdentity(c.dist); version != "" || build != "" {
				t.Fatalf("identity = version %q build %q, want no identity", version, build)
			}
		})
	}
}

// End to end through the unmodified catalog resolver: a sucatalog whose products carry real-format distribution
// files must resolve the demanded build to ITS package, never to a sibling product's.
func TestFullInstallerCatalogResolvesProductsWithLivePlistDictDistributions(t *testing.T) {
	catalog := []byte(`{"Products":{
		"122-77891":{"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"com.apple.pkg.InstallAssistant.macOSSonoma"}},
			"Distributions":{"English":"https://example.invalid/122-77891.English.dist"},
			"Packages":[{"URL":"https://example.invalid/122-77891/InstallAssistant.pkg","Size":13656161186}]},
		"142-16670":{"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"com.apple.pkg.InstallAssistant.macOSTahoe"}},
			"Distributions":{"English":"https://example.invalid/142-16670.English.dist"},
			"Packages":[{"URL":"https://example.invalid/142-16670/InstallAssistant.pkg","Size":18381960622}]},
		"142-16660":{"ExtendedMetaInfo":{"InstallAssistantPackageIdentifiers":{"SharedSupport":"com.apple.pkg.InstallAssistant.macOSSequoia"}},
			"Distributions":{"English":"https://example.invalid/142-16660.English.dist"},
			"Packages":[{"URL":"https://example.invalid/142-16660/InstallAssistant.pkg","Size":15664077639}]}}}`)
	dists := map[string]string{
		"https://example.invalid/122-77891.English.dist": liveDist(liveDistAuxinfo23J520),
		"https://example.invalid/142-16670.English.dist": liveDist(liveDistAuxinfo25G229),
		"https://example.invalid/142-16660.English.dist": liveDist(liveDistAuxinfo24H23),
	}
	fetch := func(rawURL string) ([]byte, error) {
		body, ok := dists[rawURL]
		if !ok {
			t.Fatalf("unexpected distribution URL %s", rawURL)
		}
		return []byte(body), nil
	}
	for _, c := range []struct {
		version, build, wantProduct, wantURL string
		wantSize                             int64
	}{
		{"14.8.7", "23J520", "122-77891", "https://example.invalid/122-77891/InstallAssistant.pkg", 13656161186},
		{"26.7", "25G229", "142-16670", "https://example.invalid/142-16670/InstallAssistant.pkg", 18381960622},
		{"15.8", "24H23", "142-16660", "https://example.invalid/142-16660/InstallAssistant.pkg", 15664077639},
	} {
		got, err := resolveFullInstallerCatalogPackage(catalog, c.version, c.build, "", fetch)
		if err != nil {
			t.Fatalf("%s/%s: %v", c.version, c.build, err)
		}
		if got.ProductID != c.wantProduct || got.URL != c.wantURL || got.Size != c.wantSize || got.Version != c.version || got.Build != c.build {
			t.Fatalf("%s/%s resolved to %+v, want product %s url %s size %d", c.version, c.build, got, c.wantProduct, c.wantURL, c.wantSize)
		}
	}
	// A build the catalog genuinely lacks is still a typed catalog miss (and so still reaches the AppleDB route).
	_, err := resolveFullInstallerCatalogPackage(catalog, "14.8.8", "23J620", "", fetch)
	if err == nil || !strings.Contains(err.Error(), "catalog has no InstallAssistant.pkg for 14.8.8/23J620") {
		t.Fatalf("absent build must stay a catalog miss, got %v", err)
	}
}
