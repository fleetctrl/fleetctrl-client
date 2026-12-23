package service

import (
	"KiskaLE/RustDesk-ID/internal/apps"
	"KiskaLE/RustDesk-ID/internal/auth"
	"KiskaLE/RustDesk-ID/internal/database"
	"KiskaLE/RustDesk-ID/internal/models"
	synccoordinator "KiskaLE/RustDesk-ID/internal/sync"
	"KiskaLE/RustDesk-ID/internal/tasks"
	"KiskaLE/RustDesk-ID/internal/utils"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type ApplicationManager interface {
	IsInstalled(ctx context.Context, release models.AssignedRelease, serverURL string) (bool, error)
	Install(ctx context.Context, release models.AssignedRelease, serverURL string) error
	Uninstall(ctx context.Context, release models.AssignedRelease, serverURL string) error
	Update(ctx context.Context, release models.AssignedRelease, serverURL string) (apps.UpdateResult, error)
}

type MainService struct {
	as        *auth.AuthService
	serverURL string
	Tokens    *auth.Tokens
	apps      ApplicationManager
	// tasksChanged requests a poll for tasks before the next regular one.
	tasksChanged chan struct{}
}

func NewMainService(as *auth.AuthService, serverURL string, appManager ApplicationManager) *MainService {
	if appManager == nil {
		appManager = apps.NewManager()
	}

	return &MainService{as: as, serverURL: serverURL, apps: appManager, tasksChanged: make(chan struct{}, 1)}
}

// StartTaskLoop runs the tasks requested by the hub. It polls every 30 seconds
// and whenever the event stream announces a task.
func (ms *MainService) StartTaskLoop(ctx context.Context, coordinator *synccoordinator.Coordinator) {
	synchronize := func(ctx context.Context) error { return synchronizeAll(ctx, coordinator) }
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := tasks.Poll(ctx, ms.serverURL, synchronize); err != nil && ctx.Err() == nil {
			utils.Errorf("Hub tasks: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-ms.tasksChanged:
		}
	}
}

// synchronizeAll reports the inventory and applies the assigned applications.
func synchronizeAll(ctx context.Context, coordinator *synccoordinator.Coordinator) error {
	run, err := coordinator.Run(ctx, database.SyncFull, database.TriggerManual)
	if err != nil {
		return err
	}
	if run.Status == database.SyncSuccess {
		return nil
	}
	return errors.New(syncFailure(run))
}

// syncFailure describes a failed full synchronization for the hub.
func syncFailure(run database.SyncRun) string {
	var details struct {
		Device       string `json:"device_error"`
		Applications string `json:"applications_error"`
	}
	_ = json.Unmarshal([]byte(run.DetailsJSON), &details)
	var parts []string
	if details.Device != "" {
		parts = append(parts, "inventory: "+details.Device)
	}
	if details.Applications != "" {
		parts = append(parts, "applications: "+details.Applications)
	}
	if len(parts) > 0 {
		return strings.Join(parts, "; ")
	}
	return cmp.Or(run.ErrorMessage, "synchronization ended as "+string(run.Status))
}

func nowUnixMilliPtr() *int64 {
	ts := time.Now().UnixMilli()
	return &ts
}

// reportReleaseInstallState sends the release state to the hub. errorMessage explains an ERROR state and is empty otherwise.
func (ms *MainService) reportReleaseInstallState(releaseID string, status apps.ReleaseInstallStateStatus, installedAt *int64, errorMessage string) {
	if releaseID == "" {
		return
	}

	lastSeenAt := time.Now().UnixMilli()
	if err := apps.ReportReleaseInstallState(ms.serverURL, releaseID, status, installedAt, &lastSeenAt, errorMessage); err != nil {
		utils.Errorf("Failed to report install state %s for release %s: %v", status, releaseID, err)
	}
}

func (ms *MainService) GetAuthService() *auth.AuthService {
	return ms.as
}
