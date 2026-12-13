package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// Typed reasons a restore-IPSW URL could not be resolved. The shell stager keys off the process
// exit code and the reason= token on stderr, never off prose.
const (
	variantIPSWReasonBuildNotFound    = "build-not-found"
	variantIPSWReasonVersionMismatch  = "version-mismatch"
	variantIPSWReasonDeviceNotCovered = "device-not-covered"
	variantIPSWReasonAppleDBLoad      = "appledb-unavailable"
)

const (
	variantIPSWExitMiss = 3
	variantIPSWExitLoad = 4
)

func variantIPSWCoversDevice(img variantDemandStageAppleDBImage, device string) (covers, listed bool) {
	if len(img.Devices) == 0 {
		return false, false
	}
	for _, d := range img.Devices {
		if strings.EqualFold(strings.TrimSpace(d), device) {
			return true, true
		}
	}
	return false, true
}

// selectVariantIPSWImage picks the restore IPSW for one exact build. A device filter prefers an
// artifact that lists the device; an artifact with no device list is an acceptable fallback; an
// artifact that lists devices without the requested one is excluded.
func selectVariantIPSWImage(images []variantDemandStageAppleDBImage, build, version, device string) (variantDemandStageAppleDBImage, string) {
	build, version, device = strings.TrimSpace(build), strings.TrimSpace(version), strings.TrimSpace(device)
	bestScore := -1
	var best variantDemandStageAppleDBImage
	sawBuild, sawVersion := false, false
	for _, img := range images {
		if strings.TrimSpace(img.Build) != build || strings.TrimSpace(img.URL) == "" {
			continue
		}
		sawBuild = true
		if version != "" && strings.TrimSpace(img.Version) != version {
			continue
		}
		sawVersion = true
		score := 0
		if device != "" {
			covers, listed := variantIPSWCoversDevice(img, device)
			if listed && !covers {
				continue
			}
			if covers {
				score += 4
			}
		}
		if img.Active {
			score++
		}
		if score > bestScore {
			bestScore, best = score, img
		}
	}
	switch {
	case bestScore >= 0:
		return best, ""
	case !sawBuild:
		return best, variantIPSWReasonBuildNotFound
	case !sawVersion:
		return best, variantIPSWReasonVersionMismatch
	default:
		return best, variantIPSWReasonDeviceNotCovered
	}
}

func resolveVariantIPSWURL(ctx context.Context, opts variantDemandStageOptions, build, version, device string) (variantDemandStageAppleDBImage, string, error) {
	images, err := loadVariantDemandStageAppleDB(ctx, opts)
	if err != nil {
		return variantDemandStageAppleDBImage{}, variantIPSWReasonAppleDBLoad, err
	}
	img, reason := selectVariantIPSWImage(images, build, version, device)
	return img, reason, nil
}

func cmdVariantIPSWURL(args []string) {
	opts := variantDemandStageOptions{
		Platform:       "macos",
		ResolveTimeout: time.Duration(envIntDefault("APPLEWORM_VARIANT_DEMAND_RESOLVE_TIMEOUT_SEC", 5*60)) * time.Second,
	}
	var build, version, device string
	var jsonOut bool
	fs := flag.NewFlagSet("variant-ipsw-url", flag.ExitOnError)
	fs.StringVar(&opts.Platform, "platform", opts.Platform, "variant platform (macos|ios|ipados)")
	fs.StringVar(&build, "build", "", "exact build to resolve (required)")
	fs.StringVar(&version, "version", "", "optional OS version the build must carry")
	fs.StringVar(&device, "device", "", "optional device identifier the artifact should cover")
	fs.StringVar(&opts.AppleDBJSON, "appledb-json", "", "read AppleDB JSON fixture from file instead of querying ipsw")
	fs.DurationVar(&opts.ResolveTimeout, "resolve-timeout", opts.ResolveTimeout, "deadline for each AppleDB query")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON")
	_ = fs.Parse(args)
	if strings.TrimSpace(build) == "" {
		fmt.Fprintln(os.Stderr, "variant-ipsw-url: -build is required")
		os.Exit(2)
	}
	img, reason, err := resolveVariantIPSWURL(context.Background(), opts, build, version, device)
	if err != nil {
		fmt.Fprintf(os.Stderr, "variant-ipsw-url: reason=%s: %v\n", reason, err)
		os.Exit(variantIPSWExitLoad)
	}
	if reason != "" {
		fmt.Fprintf(os.Stderr, "variant-ipsw-url: reason=%s platform=%s build=%s version=%s device=%s\n", reason, opts.Platform, build, version, device)
		os.Exit(variantIPSWExitMiss)
	}
	if jsonOut {
		emitJSON(map[string]any{"url": img.URL, "version": img.Version, "build": img.Build, "sha256": img.SHA256, "devices": img.Devices})
		return
	}
	fmt.Println(img.URL)
}
