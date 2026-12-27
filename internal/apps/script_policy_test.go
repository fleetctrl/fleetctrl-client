package apps

import (
	"encoding/json"
	"strings"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"
)

func TestValidateInstallScripts(t *testing.T) {
	for _, tc := range []struct{ name, payload, blocked string }{
		{"no scripts", "{}", ""},
		{"system", `{"requirements":[{"run_as_system":true}],"scripts":[{"phase":"pre","run_as_system":true},{"phase":"post","run_as_system":true}]}`, ""},
		{"requirement", `{"requirements":[{"run_as_system":false,"script_name":"check.ps1"}]}`, "check.ps1"},
		{"missing flag", `{"scripts":[{"phase":"pre","script_name":"before.ps1"}]}`, "before.ps1"},
		{"legacy post after valid pre", `{"scripts":[{"phase":"pre","run_as_system":true},{"phase":"post","script_name":"after.ps1","run_as_system":false}]}`, "after.ps1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var release models.AssignedRelease
			if err := json.Unmarshal([]byte(tc.payload), &release); err != nil {
				t.Fatal(err)
			}
			err := ValidateInstallScripts(release)
			if tc.blocked == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.blocked) {
				t.Fatalf("expected a block naming %s, got %v", tc.blocked, err)
			}
		})
	}
}
