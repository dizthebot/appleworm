package pocrunner

import (
	"errors"
	"fmt"
)

// BannedSurfaceGate is a pre-execute listener that refuses triggers which would
// drive a GPU / WindowServer / QuickLook render on a headless target. Such
// surfaces wedge a display-less Mac without ever reaching the CPU parser.
func BannedSurfaceGate(event interface{}) error {
	e, ok := event.(PreExecuteEvent)
	if !ok {
		return nil
	}
	if banned := bannedHeadlessSurface(e.Run.Trigger, e.Run.Setup); banned != "" {
		return errors.New(fmt.Sprintf("refused GPU/WindowServer trigger surface on headless target: %s", banned))
	}
	return nil
}
