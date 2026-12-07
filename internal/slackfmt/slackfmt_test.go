package slackfmt

import (
	"strings"
	"testing"
)

func TestNormalizeRestoresCompactBullets(t *testing.T) {
	input := "Best current leads: - CAF AudioToolbox chan layout crash is the top target. - Freshest grounded variant leads: ImageIO HEIFExif::exifIndex. - Hot parser queue: QuickLook OpenEXR."

	got := Normalize(input)

	for _, want := range []string{
		"Best current leads:\n- CAF",
		".\n- Freshest",
		".\n- Hot parser",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("normalized output missing %q:\n%s", want, got)
		}
	}
}

func TestNormalizeMarkdownBold(t *testing.T) {
	if got := Normalize("**APPLEWORM**"); got != "*APPLEWORM*" {
		t.Fatalf("Normalize bold = %q", got)
	}
}
