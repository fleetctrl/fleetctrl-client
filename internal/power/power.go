package power

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"KiskaLE/RustDesk-ID/internal/models"
)

func runPower(flag string) error {
	root := os.Getenv("SystemRoot")
	if !filepath.IsAbs(root) {
		return fmt.Errorf("invalid Windows system root")
	}
	return exec.Command(filepath.Join(root, "System32", "shutdown.exe"), flag, "/t", "0").Run()
}

// Poll handles at most one pending power action using the authenticated default client.
func Poll(ctx context.Context, serverURL string) error {
	return poll(ctx, serverURL, runPower)
}

func poll(ctx context.Context, serverURL string, run func(string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/tasks", nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("task poll returned %s", res.Status)
	}
	var data models.TaskResponse
	if err := json.NewDecoder(res.Body).Decode(&data); err != nil {
		return err
	}
	for _, task := range data.Tasks {
		if task.Status != "PENDING" || task.ID == "" {
			continue
		}
		var flag string
		switch task.Task {
		case "RESTART":
			flag = "/r"
		case "SHUTDOWN":
			flag = "/s"
		default:
			continue
		}
		// A stale poll, cancelled task or failed claim must never trigger shutdown.
		if err := powerStatus(ctx, serverURL, task.ID, "IN_PROGRESS", ""); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := run(flag); err != nil {
			return powerStatus(ctx, serverURL, task.ID, "ERROR", err.Error())
		}
		// Windows may stop the service before this final report arrives.
		return powerStatus(ctx, serverURL, task.ID, "SUCCESS", "")
	}
	return nil
}

func powerStatus(ctx context.Context, serverURL, id, status, message string) error {
	body, err := json.Marshal(map[string]string{"status": status, "error": message})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, serverURL+"/task/"+url.PathEscape(id), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var ack struct {
		Status string `json:"status"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&ack) != nil || ack.Status != "ok" {
		return fmt.Errorf("task %s: Hub did not confirm %s (%s)", id, status, res.Status)
	}
	return nil
}
