package inventory

import (
	"encoding/json"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplicationFromUninstallEntry(t *testing.T) {
	application, ok := uninstallEntry{
		displayName: " 7-Zip 25.01 (x64) ", displayVersion: "25.01", publisher: "Igor Pavlov", installDate: "20251103",
	}.application("machine", "x64")
	assert.True(t, ok)
	assert.Equal(t, models.Application{
		Name: "7-Zip 25.01 (x64)", Version: "25.01", Publisher: "Igor Pavlov", InstalledOn: "2025-11-03",
		Architecture: "x64", Scope: "machine",
	}, application)

	application, ok = uninstallEntry{displayName: "App", installDate: "3. 11. 2025", releaseType: "Product"}.application("user", "")
	assert.True(t, ok)
	assert.Equal(t, models.Application{Name: "App", Scope: "user"}, application)

	for name, entry := range map[string]uninstallEntry{
		"no name":          {displayVersion: "1.0"},
		"system component": {displayName: "Runtime", systemComponent: true},
		"part of another":  {displayName: "Language pack", parentKeyName: "Office"},
		"update":           {displayName: "KB5000000", releaseType: "Security Update"},
	} {
		_, ok := entry.application("machine", "x64")
		assert.False(t, ok, name)
	}
}

func TestSortApplications(t *testing.T) {
	zoom := models.Application{Name: "Zoom", Version: "6.1", Scope: "user"}
	git := models.Application{Name: "git", Version: "2.50", Scope: "machine"}
	gitUser := models.Application{Name: "git", Version: "2.50", Scope: "user"}
	assert.Equal(t, []models.Application{git, gitUser, zoom},
		sortApplications([]models.Application{zoom, gitUser, git, zoom}))
}

func TestIsUserSID(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-1111111111-222222222-333333333-1001":         true,
		"S-1-5-21-1111111111-222222222-333333333-1001_Classes": false,
		"S-1-12-1-1111111111-222222222-333333333-444444444":    true,
		"S-1-5-18": false,
		".DEFAULT": false,
	} {
		assert.Equal(t, want, isUserSID(sid), sid)
	}
}

// The hub keeps the previous value of a missing section and clears an empty one.
func TestDetailsDistinguishMissingAndEmptySections(t *testing.T) {
	body, err := json.Marshal(models.Details{Applications: []models.Application{}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"applications":[]}`, string(body))
}
