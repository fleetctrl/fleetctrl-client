package apps

import (
	"fmt"

	"KiskaLE/RustDesk-ID/internal/models"
)

// ValidateInstallScripts checks the entire release before any changes, including
// a reinstall's uninstall step. An absent run_as_system also decodes to false.
func ValidateInstallScripts(release models.AssignedRelease) error {
	for _, req := range release.Requirements {
		if !req.RunAsSystem {
			return legacyScriptError("requirement", req.ScriptName)
		}
	}
	for _, script := range release.Scripts {
		if !script.RunAsSystem {
			return legacyScriptError(script.Phase+"-install", script.ScriptName)
		}
	}
	return nil
}

func legacyScriptError(phase, name string) error {
	return fmt.Errorf("installation blocked: replace or remove the legacy user %s script %q in FleetCtrl Hub; only SYSTEM scripts are supported", phase, name)
}
