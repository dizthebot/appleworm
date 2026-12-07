package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

type variantMaterializeResult struct {
	Platform                  string `json:"platform,omitempty"`
	OldVersion                string `json:"old_version,omitempty"`
	NewVersion                string `json:"new_version,omitempty"`
	OldBuild                  string `json:"old_build,omitempty"`
	NewBuild                  string `json:"new_build,omitempty"`
	OldCache                  string `json:"old_cache,omitempty"`
	NewCache                  string `json:"new_cache,omitempty"`
	OldCacheSetManifestSHA256 string `json:"old_cache_set_manifest_sha256,omitempty"`
	NewCacheSetManifestSHA256 string `json:"new_cache_set_manifest_sha256,omitempty"`
	OldCacheSetFiles          int    `json:"old_cache_set_files,omitempty"`
	NewCacheSetFiles          int    `json:"new_cache_set_files,omitempty"`
	OldCacheSetBytes          int64  `json:"old_cache_set_bytes,omitempty"`
	NewCacheSetBytes          int64  `json:"new_cache_set_bytes,omitempty"`
	CacheProvenanceComplete   bool   `json:"cache_provenance_complete"`
	ElapsedSeconds            int    `json:"elapsed_seconds"`
}

func cmdVariantMaterialize(args []string) {
	opts, err := parseDiffCommandOptions(args, flag.ExitOnError)
	if err != nil {
		fmt.Fprintln(os.Stderr, "variant-materialize:", err)
		os.Exit(2)
	}
	if _, err := runVariantMaterializeOptions(opts, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "variant-materialize:", err)
		os.Exit(1)
	}
}

func runVariantMaterializeOptions(opts diffCommandOptions, stdout io.Writer) (variantMaterializeResult, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	variantdiff.ConfigureIPSWGuard(0, opts.MinFreeGB, opts.MaxRSSGB, 0)
	in := variantdiff.Input{
		OldVersion:       opts.OldVersion,
		NewVersion:       opts.NewVersion,
		OldBuild:         opts.OldBuild,
		NewBuild:         opts.NewBuild,
		Platform:         opts.Platform,
		OldDyldCachePath: opts.OldDyldCachePath,
		NewDyldCachePath: opts.NewDyldCachePath,
		OldIPSWPath:      opts.OldIPSWPath,
		NewIPSWPath:      opts.NewIPSWPath,
		DyldArch:         opts.DyldArch,
		WorkDir:          opts.WorkDir,
		CommandTimeout:   opts.Timeout,
	}
	in.TargetImages = append(in.TargetImages, opts.TargetImages...)
	in.TargetSymbols = append(in.TargetSymbols, opts.TargetSymbols...)

	ctx := context.Background()
	if opts.Deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.Deadline)
		defer cancel()
	}
	started := time.Now()
	resolved, err := variantdiff.ResolveDyldCachePaths(ctx, in, opts.WorkDir)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return variantMaterializeResult{}, fmt.Errorf("deadline exceeded: %w", err)
		}
		return variantMaterializeResult{}, err
	}
	spec := withCacheSetProvenance(diffCacheSidecar{}, resolved)
	if !spec.CacheProvenanceComplete {
		return variantMaterializeResult{}, fmt.Errorf("cache provenance incomplete after materialization old=%q new=%q", spec.OldCache, spec.NewCache)
	}
	result := variantMaterializeResult{
		Platform:                  resolved.Platform,
		OldVersion:                resolved.OldVersion,
		NewVersion:                resolved.NewVersion,
		OldBuild:                  resolved.OldBuild,
		NewBuild:                  resolved.NewBuild,
		OldCache:                  spec.OldCache,
		NewCache:                  spec.NewCache,
		OldCacheSetManifestSHA256: spec.OldCacheSetManifestSHA256,
		NewCacheSetManifestSHA256: spec.NewCacheSetManifestSHA256,
		OldCacheSetFiles:          spec.OldCacheSetFiles,
		NewCacheSetFiles:          spec.NewCacheSetFiles,
		OldCacheSetBytes:          spec.OldCacheSetBytes,
		NewCacheSetBytes:          spec.NewCacheSetBytes,
		CacheProvenanceComplete:   spec.CacheProvenanceComplete,
		ElapsedSeconds:            int(time.Since(started).Seconds()),
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return variantMaterializeResult{}, err
	}
	return result, nil
}
