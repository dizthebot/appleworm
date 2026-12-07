package variantdiff

import "sort"

// Typed completion statuses a diff sidecar records. They are structured enum
// values, never scraped prose: consumers (the CVE mark gate, the yield queue)
// decide on the exact string.
const (
	// CompletionStatusComplete means every requested target image was actually
	// read on at least one side, so an empty lead set is a real negative.
	CompletionStatusComplete = "complete"
	// CompletionStatusPartialImages means at least one explicitly requested
	// target image was never resolved in the dyld shared cache NOR as a staged
	// standalone (on-disk) Mach-O, so the run never compared bytes for it.
	CompletionStatusPartialImages = "partial-image-admission"
	// CompletionStatusPartialSymbols means the caller explicitly scoped the diff
	// to a named symbol set (-symbols), so the engine deliberately examined only
	// a subset of each image's functions. An empty lead set from such a run is
	// NEVER full-image coverage: the unexamined functions were not compared, so
	// the row must not be read as a clean negative or marked diffed/dead. This
	// scope exists so a recompile-dominated large image (AppKit, ImageIO, CoreUI,
	// CoreText) can be diffed at its advisory-named candidate leaves without the
	// per-function disassembly refinement across every changed function blowing
	// the wall-clock budget (diff-budget-exhausted / DEADLINE_EXCEEDED).
	CompletionStatusPartialSymbols = "partial-symbol-scope"
	// A changed cache image yielded no functions on at least one side, so a
	// zero-lead result cannot establish that its functions were compared.
	CompletionStatusFingerprintEmpty = "fingerprint-empty-side"
	CompletionStatusNoFunctionDelta  = "no-function-delta"
	CompletionStatusNoQualifiedLeads = "no-qualified-leads"
)

// ImageAdmission records what the diff engine actually READ for each requested
// target image.
//
// Without it an empty lead set is ambiguous. `lead_count: 0` means either "every
// requested image was read and nothing changed" (a genuine negative) or "no
// requested image was resolvable, so nothing was ever compared" (a missing-input
// blocker). Those two states produced byte-identical output — exit 0,
// completion_status "complete", `[]` on stdout — which let CVE rows whose only
// real carrier is an on-disk Mach-O (an .app helper, a framework Support/ daemon,
// an XPCServices binary, e.g. syncuid for CVE-2026-28924) be re-queued at the same
// priority forever, and invited a false `diffed` mark that nothing structurally
// prevented.
type ImageAdmission struct {
	Requested      []string `json:"images_requested,omitempty"`
	ResolvedDSC    []string `json:"images_resolved_dsc,omitempty"`
	ResolvedOnDisk []string `json:"images_resolved_ondisk,omitempty"`
	Unresolved     []string `json:"images_unresolved,omitempty"`
	// StringBaselineDegenerate names the images the cstring channel refused to make an
	// "absent from <old build>" claim about, because the OLD-side literal collection was
	// empty or too small to be a baseline (a partial subcache read exits 0). Structured
	// so a consumer can tell "no added literals" from "no usable baseline" instead of
	// reading the absence of leads as coverage.
	StringBaselineDegenerate []string `json:"images_string_baseline_degenerate,omitempty"`
	FingerprintEmpty         []string `json:"images_fingerprint_empty,omitempty"`
	OldFingerprintCount      int      `json:"old_fingerprint_count"`
	NewFingerprintCount      int      `json:"new_fingerprint_count"`
	FunctionDeltaCount       int      `json:"function_delta_count"`
	NoFunctionDelta          bool     `json:"no_function_delta,omitempty"`
	NoQualifiedLeads         bool     `json:"no_qualified_leads,omitempty"`
}

// ResolvedCount returns how many requested images were read on at least one side.
func (a ImageAdmission) ResolvedCount() int { return len(a.ResolvedDSC) + len(a.ResolvedOnDisk) }

// Complete reports whether every requested image resolved. An admission with no
// requested images at all is not complete: it carries no coverage claim.
func (a ImageAdmission) Complete() bool {
	return len(a.Requested) > 0 && len(a.Unresolved) == 0
}

// CompletionStatus maps the admission onto the typed sidecar status.
//
// scoped states whether the CALLER explicitly named the image set (-images).
// The built-in default image set is deliberately broad coverage, not a declared
// scope: many of its entries legitimately do not exist in a given cache pair, so
// holding a default run to full admission would mark essentially every run
// partial and destroy lead caching. An explicitly scoped run is the opposite —
// its image list IS the claim being tested, so an unresolved entry there means
// the run did not cover what it says it covered.
// symbolsScoped states whether the caller explicitly named a symbol subset
// (-symbols). A symbol-scoped run is strictly narrower than any image scope: it
// examined only the named functions, so its empty lead set can never be full
// coverage and is reported as partial-symbol-scope regardless of image
// resolution. All "empty == dead" consumers gate on == CompletionStatusComplete,
// so any non-complete value keeps the row huntable.
func (a ImageAdmission) CompletionStatus(imagesScoped, symbolsScoped bool) string {
	if symbolsScoped {
		return CompletionStatusPartialSymbols
	}
	if imagesScoped && len(a.Unresolved) > 0 {
		return CompletionStatusPartialImages
	}
	if imagesScoped && len(a.FingerprintEmpty) > 0 {
		return CompletionStatusFingerprintEmpty
	}
	if imagesScoped && a.NoFunctionDelta {
		return CompletionStatusNoFunctionDelta
	}
	if imagesScoped && a.NoQualifiedLeads {
		return CompletionStatusNoQualifiedLeads
	}
	return CompletionStatusComplete
}

// A retained UUID-changed image with zero function deltas cannot establish a
// clean function-level negative, even when both sides yielded fingerprints.
func (a *ImageAdmission) MarkFunctionDeltas(kept []string, count int) {
	a.FunctionDeltaCount = count
	a.NoFunctionDelta = len(kept) > 0 && count == 0
}

// Refinement can discard every changed function. For an explicitly scoped
// UUID-changed image, zero surviving leads is inconclusive rather than clean.
func (a *ImageAdmission) MarkQualifiedLeads(kept []string, leadCount int) {
	a.NoQualifiedLeads = len(kept) > 0 && leadCount == 0
}

// MarkFingerprintGaps checks only images retained by the UUID pre-gate. Images
// dropped there were proved byte-identical and need no function fingerprints.
func (a *ImageAdmission) MarkFingerprintGaps(kept []string, oldFns, newFns []IPSWFunctionFingerprint) {
	a.OldFingerprintCount = len(oldFns)
	a.NewFingerprintCount = len(newFns)
	oldImages := fingerprintImageSet(oldFns)
	newImages := fingerprintImageSet(newFns)
	for _, image := range dedupeStrings(kept) {
		candidates := imageAdmissionCandidates(image)
		oldPresent := anyImageMatches(candidates, func(candidate string) bool { return oldImages[normalizeImageKey(candidate)] })
		newPresent := anyImageMatches(candidates, func(candidate string) bool { return newImages[normalizeImageKey(candidate)] })
		if !oldPresent || !newPresent {
			a.FingerprintEmpty = append(a.FingerprintEmpty, image)
		}
	}
	sort.Strings(a.FingerprintEmpty)
}

// classifyImageAdmission is the pure decision core, factored out from the diff
// run so the policy is unit-testable without a cache, a filesystem, or ipsw.
// dscResolved/onDiskResolved answer, for one concrete candidate path, whether
// bytes for it were readable from the shared cache or from a staged standalone
// Mach-O respectively.
func classifyImageAdmission(requested []string, dscResolved, onDiskResolved func(image string) bool) ImageAdmission {
	var adm ImageAdmission
	for _, image := range dedupeStrings(requested) {
		candidates := imageAdmissionCandidates(image)
		adm.Requested = append(adm.Requested, image)
		switch {
		case anyImageMatches(candidates, dscResolved):
			adm.ResolvedDSC = append(adm.ResolvedDSC, image)
		case anyImageMatches(candidates, onDiskResolved):
			adm.ResolvedOnDisk = append(adm.ResolvedOnDisk, image)
		default:
			adm.Unresolved = append(adm.Unresolved, image)
		}
	}
	sort.Strings(adm.Requested)
	sort.Strings(adm.ResolvedDSC)
	sort.Strings(adm.ResolvedOnDisk)
	sort.Strings(adm.Unresolved)
	return adm
}

// imageAdmissionCandidates returns the requested path plus every concrete
// install-name candidate the cache lookup would have tried, so an image counts as
// admitted no matter which spelling actually resolved.
func imageAdmissionCandidates(image string) []string {
	return dedupeStrings(append([]string{image}, expandDyldImageCandidates(image)...))
}

func anyImageMatches(candidates []string, resolved func(image string) bool) bool {
	if resolved == nil {
		return false
	}
	for _, candidate := range candidates {
		if resolved(candidate) {
			return true
		}
	}
	return false
}

// runImageAdmission classifies the requested images from artifacts the run
// ALREADY produced, so it costs no extra ipsw invocation:
//   - an image whose LC_UUID resolved on BOTH sides was readable on each side,
//     which covers byte-identical images the pre-gate dropped and stripped images
//     that yield no symbols;
//   - an image that contributed function fingerprints on BOTH sides was read out
//     of the shared cache;
//   - otherwise the staged standalone component tree beside BOTH caches is
//     consulted;
//   - anything left was never compared.
//
// Admission is deliberately two-sided. A carrier staged on only one side cannot
// be diffed at all — collectModifiedSurfaceBinaryInventoryLeads skips it when
// either path is missing — so crediting one-sided resolution would reproduce
// exactly the silent empty result this record exists to expose. The measured
// instance is CVE-2026-28924: syncuid is present in the 25E253 component tree and
// absent from the 25F71 one, which is only a marker file.
func runImageAdmission(requested []string, uuidResolved map[string]bool, oldFns, newFns []IPSWFunctionFingerprint, oldCache, newCache string) ImageAdmission {
	oldFingerprinted := fingerprintImageSet(oldFns)
	newFingerprinted := fingerprintImageSet(newFns)
	dsc := func(image string) bool {
		key := normalizeImageKey(image)
		if key == "" {
			return false
		}
		return uuidResolved[key] || (oldFingerprinted[key] && newFingerprinted[key])
	}
	onDisk := func(image string) bool {
		if isPolicyTextTarget(image) {
			return componentFilePathForImage(oldCache, image) != "" &&
				componentFilePathForImage(newCache, image) != ""
		}
		return standaloneMachOPathForImage(oldCache, image) != "" &&
			standaloneMachOPathForImage(newCache, image) != ""
	}
	return classifyImageAdmission(requested, dsc, onDisk)
}
