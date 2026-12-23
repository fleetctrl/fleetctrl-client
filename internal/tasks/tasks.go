// Package tasks runs the tasks that the hub queues for this computer.
package tasks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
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
	sync  func(ctx context.Context) error
}

// reportTimeout leaves time for the hub to come back after a long synchronization.
const reportTimeout = 5 * time.Minute

// Poll handles pending tasks using the authenticated default client. It sends
// every requested wake-up packet, starts synchronizations in the background
// and then runs at most one power action.
func Poll(ctx context.Context, serverURL string, synchronize func(ctx context.Context) error) error {
	return poll(ctx, serverURL, actions{power: runPower, wake: wake, sync: synchronize})
}

func poll(serviceCtx context.Context, serverURL string, do actions) error {
	ctx, cancel := context.WithTimeout(serviceCtx, 25*time.Second)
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
		if task.Status != "PENDING" || task.ID == "" {
			continue
		}
		// A failure must not keep the remaining tasks from running.
		switch task.Task {
		case "WAKE":
			failures = append(failures, runTask(ctx, serverURL, task.ID, func() error { return do.wake(task.TaskData) }))
		case "SYNC":
			failures = append(failures, startSync(ctx, serviceCtx, serverURL, task.ID, do.sync))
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

// startSync claims a synchronization and runs it in the background, because
// installing applications can take longer than other tasks may wait.
func startSync(ctx, serviceCtx context.Context, serverURL, id string, synchronize func(ctx context.Context) error) error {
	if err := reportStatus(ctx, serverURL, id, "IN_PROGRESS", ""); err != nil {
		return err
	}
	go func() {
		status, message := "SUCCESS", ""
		if err := synchronize(serviceCtx); err != nil {
			status, message = "ERROR", err.Error()
		}
		ctx, cancel := context.WithTimeout(serviceCtx, reportTimeout)
		defer cancel()
		if err := reportStatus(ctx, serverURL, id, status, message); err != nil && serviceCtx.Err() == nil {
			log.Printf("Synchronization result not reported: %v", err)
		}
	}()
	return nil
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
