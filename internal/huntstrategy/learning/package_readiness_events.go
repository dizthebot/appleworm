package learning

import "encoding/json"

const packageReadinessEventsFileName = "package_readiness_events.jsonl"

// AppendPackageReadinessEvent appends one typed row to the package readiness event ledger
// (the same file runner/hunt-orchestrator.mjs appends to), under the store file lock.
func AppendPackageReadinessEvent(ev map[string]any) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return appendLineLocked(dataPath(packageReadinessEventsFileName), append(line, '\n'))
}
