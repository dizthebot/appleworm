package variantdiff

import (
	"path/filepath"
	"strings"
)

// expandDyldImageList expands each requested image path into the concrete
// candidate install names that may appear in a dyld_shared_cache, then dedupes.
// Moved here from the activities package so the diff core is self-contained.
func expandDyldImageList(images []string) []string {
	var out []string
	for _, image := range images {
		out = append(out, expandDyldImageCandidates(image)...)
	}
	return dedupeStrings(out)
}

func expandDyldImageCandidates(image string) []string {
	image = strings.Trim(strings.TrimSpace(image), "'\"`")
	if image == "" || strings.ContainsAny(image, "*?[]") {
		return nil
	}
	if !strings.Contains(image, ".framework") {
		return []string{image}
	}

	seen := map[string]bool{image: true}
	out := []string{}
	lastFrameworkEnd := strings.LastIndex(image, ".framework") + len(".framework")
	lastRemainder := strings.TrimPrefix(image[lastFrameworkEnd:], "/")
	if lastRemainder != "" && lastRemainder != "Versions" && lastRemainder != "Versions/A" {
		out = append(out, image)
	}
	queue := []string{image}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, candidate := range frameworkVersionCandidates(current) {
			if seen[candidate] {
				continue
			}
			seen[candidate] = true
			out = append(out, candidate)
			queue = append(queue, candidate)
		}
	}
	return dedupeStrings(out)
}

func frameworkVersionCandidates(image string) []string {
	var out []string
	for searchStart := 0; searchStart < len(image); {
		idx := strings.Index(image[searchStart:], ".framework")
		if idx < 0 {
			break
		}
		frameworkEnd := searchStart + idx + len(".framework")
		frameworkRoot := image[:frameworkEnd]
		frameworkName := strings.TrimSuffix(filepath.Base(frameworkRoot), ".framework")
		remainder := strings.TrimPrefix(image[frameworkEnd:], "/")
		switch {
		case remainder == "":
			out = append(out,
				frameworkRoot+"/"+frameworkName,
				frameworkRoot+"/Versions/A/"+frameworkName,
			)
		case remainder == "Versions" || remainder == "Versions/A":
			out = append(out, frameworkRoot+"/Versions/A/"+frameworkName)
		case strings.HasPrefix(remainder, "Versions/"):
			// This framework root is already versioned; a later nested framework
			// in the same path may still need its own Versions/A component.
		default:
			out = append(out, frameworkRoot+"/Versions/A/"+remainder)
		}
		searchStart = frameworkEnd
	}
	return out
}
