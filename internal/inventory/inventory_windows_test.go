package inventory

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStorageMapping(t *testing.T) {
	assert.Equal(t, []models.Disk{
		{Name: "Samsung SSD 990 PRO", MediaType: "SSD", BusType: "NVMe", SizeBytes: 1 << 40, Health: "healthy"},
		{Name: "Unknown", SizeBytes: 1},
	}, newDisks([]msftPhysicalDisk{
		{FriendlyName: "Samsung SSD 990 PRO ", MediaType: 4, BusType: 17, Size: 1 << 40},
		{FriendlyName: "Unknown", HealthStatus: 5, Size: 1},
	}))
	assert.Equal(t, map[string]bool{"C:": true, "D:": false}, protectedDrives([]win32EncryptableVolume{
		{DriveLetter: "C:", ProtectionStatus: 1}, {DriveLetter: "D:"}, {DriveLetter: "E:", ProtectionStatus: 2}, {},
	}))
}

// TestCollect prints the inventory of the current computer. Run it as
// administrator, because the BitLocker status is not available to other users.
func TestCollect(t *testing.T) {
	if os.Getenv("FLEETCTRL_TEST_HARDWARE") != "1" {
		t.Skip("set FLEETCTRL_TEST_HARDWARE=1 to query the local Windows computer")
	}
	details := Collect(context.Background())
	body, err := json.MarshalIndent(details, "", "  ")
	require.NoError(t, err)
	t.Logf("%s", body)

	require.NotNil(t, details.Device)
	require.NotNil(t, details.Windows)
	assert.NotEmpty(t, details.Windows.Build)
	assert.NotZero(t, details.Windows.InstalledAt)
	assert.NotEmpty(t, details.Volumes)
	assert.NotEmpty(t, details.Disks)
	assert.NotEmpty(t, details.Adapters)
	assert.NotEmpty(t, details.Applications)
}
