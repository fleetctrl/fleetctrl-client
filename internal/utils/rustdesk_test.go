package utils

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"KiskaLE/RustDesk-ID/internal/models"
)

func TestRustDeskNotInstalled(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir())
	t.Setenv("ProgramFiles(x86)", t.TempDir())
	id, err := GetRustDeskID(context.Background())
	if err != nil || id != "" {
		t.Fatalf("unexpected RustDesk ID %q or error %v", id, err)
	}
	data, err := json.Marshal(models.Computer{RustdeskID: id})
	if err != nil || strings.Contains(string(data), "rustdesk_id") {
		t.Fatalf("expected inventory without RustDesk ID, got %s (%v)", data, err)
	}
}

func TestRustDeskInventory(t *testing.T) {
	id, err := parseRustDeskID("  1234567890\r\n")
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(models.Computer{RustdeskID: id})
	if err != nil || !strings.Contains(string(data), `"rustdesk_id":"1234567890"`) {
		t.Fatalf("unexpected inventory %s (%v)", data, err)
	}
	for _, output := range []string{"", "0", "not ready"} {
		if id, err := parseRustDeskID(output); err == nil || id != "" {
			t.Errorf("accepted invalid RustDesk output %q", output)
		}
	}
}
