package slackfmt

import "strings"

// Normalize converts common Markdown emitted by reports/prompts into Slack mrkdwn.
func Normalize(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	value = strings.ReplaceAll(value, "**", "*")
	value = restoreCompactBullets(value)
	return strings.TrimSpace(value)
}

func restoreCompactBullets(value string) string {
	replacements := []struct {
		old string
		new string
	}{
		{": - ", ":\n- "},
		{". - ", ".\n- "},
		{"! - ", "!\n- "},
		{"? - ", "?\n- "},
	}
	for _, repl := range replacements {
		value = strings.ReplaceAll(value, repl.old, repl.new)
	}
	return value
}
