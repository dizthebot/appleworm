package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

func TestGoOverseerRunsTypedHighEVIntentWithoutNextCommand(t *testing.T) {
	critical := yieldNextItem{
		Kind:             "variant-diff",
		Priority:         220,
		LeadKey:          "apple-cve-cve-2026-43719-macos-27-smb",
		RewardCeilingUSD: 1000000,
		NextCommand:      "./bin/appleworm-mem -old malformed-display-only",
		ExecutionIntent: &yieldExecutionIntent{
			Kind:    "apple-cve-variant-diff",
			LeadKey: "apple-cve-cve-2026-43719-macos-27-smb",
			AppleCVEVariantDiff: &appleCVEVariantDiffIntent{
				LeadKey:  "apple-cve-cve-2026-43719-macos-27-smb",
				Artifact: "work/variant-diff/leads/smb.json",
			},
		},
	}
	items := []yieldNextItem{
		{Kind: "high-reward-lead", Priority: 200, LeadKey: "manual-only", NextCommand: "./bin/appleworm-mem yield-plan matrix"},
		critical,
	}
	var executed []string
	result := goOverseerRunItems(context.Background(), items, 2, false,
		func(_ context.Context, item yieldNextItem, _ bool, _ io.Writer, _ io.Writer) (yieldExecuteResult, error) {
			if strings.Contains(item.NextCommand, "-old malformed") {
				// The fake executor records the lead but deliberately does not parse
				// NextCommand; the typed intent is the only contract under test.
				executed = append(executed, item.ExecutionIntent.Kind+":"+item.ExecutionIntent.LeadKey)
			}
			return yieldExecuteResult{Kind: item.ExecutionIntent.Kind, LeadKey: item.ExecutionIntent.LeadKey, Artifact: item.ExecutionIntent.AppleCVEVariantDiff.Artifact}, nil
		}, io.Discard, io.Discard)
	if len(result.Errors) != 0 {
		t.Fatalf("go overseer errors=%v", result.Errors)
	}
	if result.Scanned != 2 || result.Executed != 1 || result.Skipped != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if len(executed) != 1 || executed[0] != "apple-cve-variant-diff:apple-cve-cve-2026-43719-macos-27-smb" {
		t.Fatalf("typed critical lead was not executed: executed=%v result=%+v", executed, result)
	}
}

func TestGoOverseerRunsTypedVariantMutationIntent(t *testing.T) {
	root := t.TempDir()
	sourceArtifact := filepath.Join(root, "VERIFY.log")
	if err := os.WriteFile(sourceArtifact, []byte("TARGET_TRIGGER_SENT=true\nVERIFY_VM_STATUS=completed_no_crash\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	item := yieldNextItem{
		Kind:             "variant-mutation",
		Priority:         210,
		LeadKey:          "apple-cve-cve-2026-55557-macos-27-smb",
		RewardCeilingUSD: 100000,
		ExecutionIntent: &yieldExecutionIntent{
			Kind:    "apple-cve-variant-mutation",
			LeadKey: "apple-cve-cve-2026-55557-macos-27-smb",
			AppleCVEVariantMutation: &appleCVEVariantMutationIntent{
				LeadKey:              "apple-cve-cve-2026-55557-macos-27-smb",
				SourceArtifact:       sourceArtifact,
				MutationPlanArtifact: filepath.Join(root, "MUTATION-PLAN.md"),
				Target:               "mount_smbfs:smbfs",
				MaxArtifactBytes:     1 << 20,
			},
		},
	}
	result := goOverseerRunItems(context.Background(), []yieldNextItem{item}, 1, true, executeYieldNextItem, io.Discard, io.Discard)
	if len(result.Errors) != 0 {
		t.Fatalf("go overseer errors=%v", result.Errors)
	}
	if result.Scanned != 1 || result.Executed != 1 || result.Skipped != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Results[0].Kind != "apple-cve-variant-mutation" || result.Results[0].Artifact == "" {
		t.Fatalf("mutation intent did not execute: %+v", result.Results)
	}
}

func TestYieldExecuteSuppressesRawDiffJSON(t *testing.T) {
	root := t.TempDir()
	oldCache := filepath.Join(root, "old", "dyld_shared_cache_arm64e")
	newCache := filepath.Join(root, "new", "dyld_shared_cache_arm64e")
	for _, path := range []string{oldCache, newCache} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(filepath.Base(filepath.Dir(path))), 0o640); err != nil {
			t.Fatal(err)
		}
	}

	image := "/System/Library/PrivateFrameworks/Foo.framework/Foo"
	intent := &appleCVEVariantDiffIntent{
		LeadKey:         "apple-cve-test-raw-output",
		OldVersion:      "27.0",
		NewVersion:      "27.0",
		OldBuild:        "26A5425a",
		NewBuild:        "26A428",
		OldCache:        oldCache,
		NewCache:        newCache,
		Images:          []string{image},
		WorkDir:         filepath.Join(root, "work"),
		MaxLeads:        1,
		Top:             1,
		TimeoutSeconds:  60,
		DeadlineSeconds: 60,
	}
	opts := intent.diffOptions()
	in := variantdiff.Input{
		OldVersion:       opts.OldVersion,
		NewVersion:       opts.NewVersion,
		OldBuild:         opts.OldBuild,
		NewBuild:         opts.NewBuild,
		Platform:         opts.Platform,
		OldDyldCachePath: opts.OldDyldCachePath,
		NewDyldCachePath: opts.NewDyldCachePath,
		DyldArch:         opts.DyldArch,
		MaxLeads:         opts.MaxLeads,
		WorkDir:          opts.WorkDir,
		CommandTimeout:   opts.Timeout,
		TargetImages:     append([]string(nil), opts.TargetImages...),
	}.WithDefaults()
	intent.Artifact = filepath.Join(opts.WorkDir, "leads", diffCacheKey(in)+".json")

	wlHash, _ := variantdiff.WatchlistHash()
	if wlHash == "" {
		wlHash = "unknown"
	}
	sidecar := diffCacheSidecar{
		WatchlistHash:     wlHash,
		MaxLeads:          opts.MaxLeads,
		TimeoutSeconds:    int(opts.Timeout.Seconds()),
		DeadlineSeconds:   int(opts.Deadline.Seconds()),
		TargetImages:      in.TargetImages,
		CreatedAt:         time.Now().UTC().Format(time.RFC3339),
		LeadCount:         1,
		CompletionStatus:  variantdiff.CompletionStatusComplete,
		ImagesRequested:   in.TargetImages,
		ImagesResolvedDSC: in.TargetImages,
	}
	sidecar = withCacheSetProvenance(sidecar, in)
	sidecar.SpecHash = diffSpecHash(in, opts.MaxLeads, wlHash, sidecar.OldCacheSetManifestSHA256, sidecar.NewCacheSetManifestSHA256)
	if !sidecar.CacheProvenanceComplete {
		t.Fatalf("test cache provenance incomplete: %+v", sidecar)
	}
	leads := []variantdiff.Lead{{
		ID:             "raw-json-sentinel",
		Source:         "test",
		LeadType:       "changed_function",
		TargetBinary:   image,
		TargetFunction: "__foo",
		OldVersion:     intent.OldVersion,
		NewVersion:     intent.NewVersion,
		Hypothesis:     "raw-json-sentinel must stay out of execute stdout",
		Evidence:       "cached",
		Confidence:     1,
		Rank:           1,
	}}
	if err := writeDiffCache(intent.Artifact, intent.Artifact+".sidecar", leads, sidecar); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	result, err := executeAppleCVEVariantDiffIntent(context.Background(), nil, intent, false, &stdout, io.Discard)
	if err != nil {
		t.Fatalf("executeAppleCVEVariantDiffIntent: %v", err)
	}
	if result.LeadCount != 1 || !result.FromCache {
		t.Fatalf("unexpected result: %+v", result)
	}
	if got := stdout.String(); got != "" {
		t.Fatalf("typed execute leaked raw diff output: %q", got)
	}
}
