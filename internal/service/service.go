package service

import (
	"KiskaLE/RustDesk-ID/internal/apps"
	"KiskaLE/RustDesk-ID/internal/auth"
	"KiskaLE/RustDesk-ID/internal/models"
	"KiskaLE/RustDesk-ID/internal/power"
	"KiskaLE/RustDesk-ID/internal/utils"
	"context"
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
}

func NewMainService(as *auth.AuthService, serverURL string, appManager ApplicationManager) *MainService {
	if appManager == nil {
		appManager = apps.NewManager()
	}

	return &MainService{as: as, serverURL: serverURL, apps: appManager}
}

func (ms *MainService) StartPowerTasks(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := power.Poll(ctx, ms.serverURL); err != nil && ctx.Err() == nil {
			utils.Errorf("Power request: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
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
