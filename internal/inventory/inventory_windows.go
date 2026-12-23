// Package inventory reads details about the computer: firmware, Windows,
// security features, disks, network adapters and installed applications.
//
// It only reads the registry and calls Windows APIs and WMI inside the process.
// Starting PowerShell or other tools, opening raw disks and querying the
// installed antivirus make security software suspicious, so don't add them.
package inventory

import (
	"context"

	"KiskaLE/RustDesk-ID/internal/models"
	"KiskaLE/RustDesk-ID/internal/utils"
)

// Collect reads every section it can. A section that fails is logged and left
// out, so it never blocks the rest of the inventory.
func Collect(ctx context.Context) *models.Details {
	details := &models.Details{}
	report := func(section string, err error) {
		if err != nil {
			utils.Errorf("Failed to read %s: %v", section, err)
		}
	}

	var err error
	details.Device, details.MemoryModules, err = readFirmware()
	report("firmware information", err)
	details.Windows, err = readWindows()
	report("Windows information", err)
	details.Security = readSecurity()
	details.Graphics, err = readGraphics()
	report("graphics adapters", err)
	details.Adapters, err = readAdapters()
	report("network adapters", err)
	details.Applications, err = readApplications()
	report("installed applications", err)
	details.Volumes, err = readVolumes()
	report("volumes", err)

	storage, err := queryStorage(ctx)
	report("storage information", err)
	details.Disks = storage.disks
	for i := range details.Volumes {
		if protected, ok := storage.bitLocker[details.Volumes[i].Drive]; ok {
			details.Volumes[i].BitLocker = &protected
		}
	}
	return details
}
