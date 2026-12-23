package inventory

import (
	"cmp"
	"slices"
	"strings"

	"KiskaLE/RustDesk-ID/internal/models"
)

// uninstallEntry holds the values of one subkey of the Uninstall registry key.
type uninstallEntry struct {
	displayName     string
	displayVersion  string
	publisher       string
	installDate     string
	releaseType     string
	parentKeyName   string
	systemComponent bool
}

// application returns the application of an entry. Like the Windows settings,
// it leaves out hidden components and updates of other applications.
func (e uninstallEntry) application(scope, architecture string) (models.Application, bool) {
	name := strings.TrimSpace(e.displayName)
	if name == "" || e.systemComponent || e.parentKeyName != "" || e.isUpdate() {
		return models.Application{}, false
	}
	return models.Application{
		Name:         name,
		Version:      strings.TrimSpace(e.displayVersion),
		Publisher:    strings.TrimSpace(e.publisher),
		InstalledOn:  reformatDate("20060102", e.installDate),
		Architecture: architecture,
		Scope:        scope,
	}, true
}

// isUpdate recognizes release types such as "Security Update" and "Hotfix".
func (e uninstallEntry) isUpdate() bool {
	releaseType := strings.ToLower(e.releaseType)
	return strings.Contains(releaseType, "update") || strings.Contains(releaseType, "hotfix")
}

// sortApplications orders applications by name and removes repeated ones, such
// as an application that several users installed.
func sortApplications(applications []models.Application) []models.Application {
	compare := func(a, b models.Application) int {
		return cmp.Or(
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Publisher, b.Publisher),
			cmp.Compare(a.Scope, b.Scope),
			cmp.Compare(a.Architecture, b.Architecture),
		)
	}
	slices.SortStableFunc(applications, compare)
	return slices.CompactFunc(applications, func(a, b models.Application) bool { return compare(a, b) == 0 })
}

// isUserSID reports whether a subkey of HKEY_USERS is the profile of a local,
// domain or Entra ID user.
func isUserSID(name string) bool {
	return (strings.HasPrefix(name, "S-1-5-21-") || strings.HasPrefix(name, "S-1-12-1-")) &&
		!strings.HasSuffix(strings.ToLower(name), "_classes")
}
