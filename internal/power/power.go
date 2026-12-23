package power

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// actions are the operations a task can request from this computer.
type actions struct {
	power func(flag string) error
	wake  func(data json.RawMessage) error
}

// Poll handles pending tasks using the authenticated default client. It sends
// every requested wake-up packet and then runs at most one power action.
func Poll(ctx context.Context, serverURL string) error {
	return poll(ctx, serverURL, actions{power: runPower, wake: wake})
}

func poll(ctx context.Context, serverURL string, do actions) error {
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
	var failures []error
	for _, task := range data.Tasks {
		if task.Status != "PENDING" || task.ID == "" || task.Task != "WAKE" {
			continue
		}
		// Other computers may still need this one, so continue after a failure.
		if err := runTask(ctx, serverURL, task.ID, func() error { return do.wake(task.TaskData) }); err != nil {
			failures = append(failures, err)
		}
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
		// Windows may stop the service before the final report arrives.
		failures = append(failures, runTask(ctx, serverURL, task.ID, func() error { return do.power(flag) }))
		break
	}
	return errors.Join(failures...)
}

// runTask claims a task, runs it once and reports the result. A stale poll,
// cancelled task or failed claim must never trigger the action.
func runTask(ctx context.Context, serverURL, id string, run func() error) error {
	if err := reportStatus(ctx, serverURL, id, "IN_PROGRESS", ""); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := run(); err != nil {
		return reportStatus(ctx, serverURL, id, "ERROR", err.Error())
	}
	return reportStatus(ctx, serverURL, id, "SUCCESS", "")
}

func reportStatus(ctx context.Context, serverURL, id, status, message string) error {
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
