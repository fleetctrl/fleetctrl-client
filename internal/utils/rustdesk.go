package utils

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// GetRustDeskID returns an empty ID when RustDesk is not installed.
func GetRustDeskID(ctx context.Context) (string, error) {
	for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		root := os.Getenv(key)
		if !filepath.IsAbs(root) {
			continue
		}
		path := filepath.Join(root, "RustDesk", "rustdesk.exe")
		if _, err := os.Stat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return "", err
		}

		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, path, "--get-id").Output()
		if err != nil {
			return "", err
		}
		return parseRustDeskID(string(output))
	}
	return "", nil
}

func parseRustDeskID(output string) (string, error) {
	id := strings.TrimSpace(output)
	value, err := strconv.ParseUint(id, 10, 53)
	if err != nil || value == 0 {
		return "", fmt.Errorf("invalid RustDesk ID")
	}
	return id, nil
}
