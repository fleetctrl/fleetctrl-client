package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"KiskaLE/RustDesk-ID/internal/appicons"
	"KiskaLE/RustDesk-ID/internal/apps"
	"KiskaLE/RustDesk-ID/internal/database"
	"KiskaLE/RustDesk-ID/internal/inventory"
	"KiskaLE/RustDesk-ID/internal/models"
	synccoordinator "KiskaLE/RustDesk-ID/internal/sync"
	"KiskaLE/RustDesk-ID/internal/utils"
)

type ComputerSyncResult struct {
	CompletedAt time.Time `json:"completed_at"`
}

type ApplicationSyncResult struct {
	CompletedAt  time.Time `json:"completed_at"`
	Total        int       `json:"total"`
	Installed    int       `json:"installed"`
	NotInstalled int       `json:"not_installed"`
	Errors       int       `json:"errors"`
}

func (ms *MainService) SyncComputerOnce(ctx context.Context) (ComputerSyncResult, error) {
	result := ComputerSyncResult{}
	computerName, err := utils.GetComputerName()
	if err != nil {
		return result, fmt.Errorf("read computer name: %w", err)
	}
	computerIP, _ := utils.GetComputerIP()
	osName, _ := utils.GetComputerOS()
	osVersion, _ := utils.GetComputerOSVersion()
	loginUser, _ := utils.GetCurrentUser()
	intuneID, _ := utils.GetIntuneID()
	hardware, hardwareErr := utils.GetComputerHardware(ctx)
	if hardwareErr != nil {
		return result, fmt.Errorf("read hardware inventory: %w", hardwareErr)
	}
	rustdeskID, err := utils.GetRustDeskID(ctx)
	if err != nil {
		utils.Errorf("Failed to read RustDesk ID: %v", err)
	}
	network, err := utils.GetComputerNetwork()
	if err != nil {
		utils.Errorf("Failed to read network adapter: %v", err)
	}
	computer := models.Computer{
		Name: computerName, RustdeskID: rustdeskID, IP: computerIP, OS: osName,
		OSVersion: osVersion, LoginUser: loginUser, IntuneID: intuneID,
		Hardware: hardware, Network: network, Details: inventory.Collect(ctx),
	}
	body, err := json.Marshal(computer)
	if err != nil {
		return result, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, ms.serverURL+"/computer/hardware-sync", bytesReader(body))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return result, fmt.Errorf("send computer state: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return result, fmt.Errorf("server returned %s", res.Status)
	}
	result.CompletedAt = time.Now().UTC()
	return result, nil
}

func bytesReader(data []byte) *bytes.Reader { return bytes.NewReader(data) }

func (ms *MainService) fetchAssignedApps(ctx context.Context) ([]models.AssignedApp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ms.serverURL+"/apps/assigned", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-FleetCtrl-App-Icons", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("load assigned applications: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned %s", res.Status)
	}

	var response models.AssignedAppsResponse
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		return nil, fmt.Errorf("decode assigned applications: %w", err)
	}

	return response.Apps, nil
}

func stateFromAssignment(app models.AssignedApp, release models.AssignedRelease) database.ManagedAppState {
	wingetID := ""

	if release.Winget != nil {
		wingetID = release.Winget.WingetID
	}

	return database.ManagedAppState{
		ReleaseID: release.ID, AppID: app.ID, DisplayName: app.DisplayName, IconFileID: app.IconFileID,
		Publisher: app.Publisher, Version: release.Version, InstallerType: release.InstallerType,
		WingetID: wingetID, AssignType: release.AssignType, DesiredAction: release.Action,
		DetectedStatus: database.DetectionUnknown, OperationStatus: database.OperationIdle,
	}
}

func newestAssignments(assigned []models.AssignedApp) ([]database.ManagedAppState, map[string]models.AssignedRelease) {
	states := make([]database.ManagedAppState, 0, len(assigned))
	releases := make(map[string]models.AssignedRelease)

	for _, app := range assigned {
		if len(app.Releases) == 0 {
			continue
		}
		release := app.Releases[len(app.Releases)-1]
		if release.AssignType == "exclude" {
			continue
		}
		states = append(states, stateFromAssignment(app, release))
		releases[release.ID] = release
	}

	return states, releases
}

// refreshAssignedApplicationStates detects every assigned release and reports the result to the hub.
// A release with an unresolved operation failure is reported as ERROR with that failure's message, so the
// error stays visible on the hub between retries instead of being overwritten by plain detection.
func (ms *MainService) refreshAssignedApplicationStates(ctx context.Context, assigned []models.AssignedApp) (ApplicationSyncResult, error) {
	var result ApplicationSyncResult
	repo := database.DefaultRepository()

	if repo == nil {
		return result, fmt.Errorf("database is not initialized")
	}

	observedAt := time.Now().UTC()
	states, releases := newestAssignments(assigned)

	if err := repo.UpsertAssignedApps(ctx, states, observedAt); err != nil {
		return result, fmt.Errorf("save assignments: %w", err)
	}

	// Icon downloads must never delay detection or installation.
	go appicons.Sync(ctx, repo, ms.serverURL)
	result.Total = len(states)
	for _, state := range states {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		release := releases[state.ReleaseID]
		if release.Action == "install" {
			if err := apps.ValidateInstallScripts(release); err != nil {
				result.Errors++
				ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateError, nil, err.Error())
				continue
			}
		}
		installed, err := ms.apps.IsInstalled(ctx, release, ms.serverURL)
		checkedAt := time.Now().UTC()
		if err != nil {
			result.Errors++
			message := summarizeError(err)
			_ = repo.UpdateDetectionState(ctx, state.ReleaseID, database.DetectionUnknown, checkedAt, message)
			// Keep the operation's own error on the hub rather than replacing it with this secondary one.
			if failure, ok := activeOperationFailure(ctx, repo, state.ReleaseID, database.DetectionUnknown); ok {
				message = failure.Message
			} else {
				message = "detection failed: " + message
			}
			ms.reportReleaseInstallState(state.ReleaseID, apps.ReleaseInstallStateError, nil, message)
			continue
		}
		status := database.DetectionNotInstalled
		reportStatus := apps.ReleaseInstallStateUninstalled
		if installed {
			status = database.DetectionInstalled
			reportStatus = apps.ReleaseInstallStateInstalled
			result.Installed++
		} else {
			result.NotInstalled++
		}
		if err := repo.UpdateDetectionState(ctx, state.ReleaseID, status, checkedAt, ""); err != nil {
			result.Errors++
			continue
		}
		if failure, ok := activeOperationFailure(ctx, repo, state.ReleaseID, status); ok {
			ms.reportReleaseInstallState(state.ReleaseID, apps.ReleaseInstallStateError, nil, failure.Message)
			continue
		}
		ms.reportReleaseInstallState(state.ReleaseID, reportStatus, nil, "")
	}

	result.CompletedAt = time.Now().UTC()

	if result.Errors > 0 {
		return result, fmt.Errorf("%d application checks failed", result.Errors)
	}

	return result, nil
}

// activeOperationFailure returns the release's stored operation failure unless detection shows it no
// longer applies, in which case the failure is cleared.
func activeOperationFailure(ctx context.Context, repo *database.SQLiteRepository, releaseID string, status database.DetectionStatus) (database.OperationFailure, bool) {
	failure, ok, err := repo.GetOperationFailure(ctx, releaseID)
	if err != nil || !ok {
		return database.OperationFailure{}, false
	}
	if failure.ResolvedBy(status) {
		_ = repo.ClearOperationFailure(ctx, releaseID)
		return database.OperationFailure{}, false
	}
	return failure, true
}

func (ms *MainService) RefreshAssignedApplicationStates(ctx context.Context) (ApplicationSyncResult, error) {
	assigned, err := ms.fetchAssignedApps(ctx)

	if err != nil {
		return ApplicationSyncResult{}, err
	}

	return ms.refreshAssignedApplicationStates(ctx, assigned)
}

func (ms *MainService) ReconcileAssignedApplications(ctx context.Context) (ApplicationSyncResult, error) {
	assigned, err := ms.fetchAssignedApps(ctx)
	if err != nil {
		return ApplicationSyncResult{}, err
	}

	statusResult, statusErr := ms.refreshAssignedApplicationStates(ctx, assigned)

	repo := database.DefaultRepository()
	if repo == nil {
		return statusResult, fmt.Errorf("database is not initialized")
	}

	for _, app := range assigned {
		if err := ctx.Err(); err != nil {
			return statusResult, err
		}

		if len(app.Releases) == 0 {
			continue
		}

		release := app.Releases[len(app.Releases)-1]
		if release.AssignType == "exclude" {
			continue
		}

		// Refresh already reports this configuration error. Never remove an
		// installed app for a reinstall that cannot proceed.
		if release.Action == "install" {
			if err := apps.ValidateInstallScripts(release); err != nil {
				if app.ReinstallRequestedAt != nil {
					now := time.Now().UnixMilli()
					if reportErr := apps.ReportReinstallResult(ms.serverURL, release.ID, apps.ReleaseInstallStateError, nil, &now, err.Error(), *app.ReinstallRequestedAt); reportErr != nil {
						utils.Errorf("Failed to acknowledge blocked reinstall of release %s: %v", release.ID, reportErr)
					}
				}
				continue
			}
		}

		installed, detectErr := ms.apps.IsInstalled(ctx, release, ms.serverURL)
		if detectErr != nil {
			continue
		}

		if release.Action == "install" && app.ReinstallRequestedAt != nil {
			ms.performReinstall(ctx, app, release, installed, *app.ReinstallRequestedAt)
			continue
		}

		switch {
		case release.Action == "install" && !installed:
			ms.performInstall(ctx, app, release)

		case release.Action == "install" && installed && app.AutoUpdate:
			ms.performUpdate(ctx, app, release)

		case release.Action == "uninstall" && installed:
			ms.performUninstall(ctx, app, release)
		}
	}

	final, finalErr := ms.refreshAssignedApplicationStates(ctx, assigned)
	if statusErr != nil || finalErr != nil {
		final.Errors += statusResult.Errors
		return final, fmt.Errorf("application reconciliation completed with errors")
	}

	return final, nil
}

// performInstall installs a missing release.
func (ms *MainService) performInstall(ctx context.Context, app models.AssignedApp, release models.AssignedRelease) {
	allowed, err := database.ShouldAttemptApp(release.ID)

	if err != nil || !allowed {
		return
	}

	if err := ms.installRelease(ctx, app, release, "reconcile"); err != nil {
		ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateError, nil, err.Error())
		return
	}
	ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateInstalled, nowUnixMilliPtr(), "")
}

// installRelease runs the installation and records it locally. The caller reports the final state to the hub.
// A returned error carries the message stored as the release's operation failure.
func (ms *MainService) installRelease(ctx context.Context, app models.AssignedApp, release models.AssignedRelease, source string) error {
	repo := database.DefaultRepository()
	now := time.Now().UTC()
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationInstalling, "")
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "install_started", Source: source, CreatedAt: now})
	ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateInstalling, nil, "")
	if err := ms.apps.Install(ctx, release, ms.serverURL); err != nil {
		message := summarizeError(err)
		_ = database.RecordAppFailure(release.ID)
		_ = repo.UpdateOperationState(ctx, release.ID, database.OperationError, message)
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "install_failed", Source: source, Message: message, CreatedAt: time.Now().UTC()})
		return recordOperationFailure(ctx, repo, release.ID, database.FailedInstall, "install failed: "+message)
	}

	installed, detectErr := ms.apps.IsInstalled(ctx, release, ms.serverURL)
	if detectErr != nil || !installed {
		message := "installation could not be verified: app was not detected after install"
		if detectErr != nil {
			message = "installation could not be verified: " + summarizeError(detectErr)
		}
		_ = repo.UpdateOperationState(ctx, release.ID, database.OperationError, message)
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "install_failed", Source: source, Message: message, CreatedAt: time.Now().UTC()})
		return recordOperationFailure(ctx, repo, release.ID, database.FailedInstall, message)
	}

	completed := time.Now().UTC()
	_ = database.ResetAppFailures(release.ID)
	_ = repo.ClearOperationFailure(ctx, release.ID)
	_ = repo.MarkInstalledByClient(ctx, release.ID, completed)
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationIdle, "")
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "install_succeeded", Source: source, CreatedAt: completed})
	return nil
}

// performReinstall handles a reinstall requested from the hub: it removes the app, installs it again
// and acknowledges the request so the hub does not ask for it again.
// The uninstall is attempted even when detection reports the app as absent, because a failed or
// partial installation usually fails detection while still leaving remnants behind.
// Failure backoff is bypassed because the request is an explicit administrator action.
func (ms *MainService) performReinstall(ctx context.Context, app models.AssignedApp, release models.AssignedRelease, installed bool, requestedAt int64) {
	repo := database.DefaultRepository()
	_ = database.ResetAppFailures(release.ID)
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "reinstall_requested", Source: "server", CreatedAt: time.Now().UTC()})
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationUninstalling, "")
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_started", Source: "reinstall", CreatedAt: time.Now().UTC()})
	if err := ms.apps.Uninstall(ctx, release, ms.serverURL); err != nil {
		// A broken installation often has a broken uninstall too, and an app that was never installed
		// cannot be uninstalled at all; either way the fresh install still gets its chance.
		message := summarizeError(err)
		if installed {
			utils.Errorf("Uninstall before reinstall of release %s failed, continuing with install: %v", release.ID, err)
		} else {
			message = "app was not detected before reinstall: " + message
			utils.Infof("Cleanup uninstall before reinstall of release %s failed (app was not detected), continuing with install: %v", release.ID, err)
		}
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_failed", Source: "reinstall", Message: message, CreatedAt: time.Now().UTC()})
	} else {
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_succeeded", Source: "reinstall", CreatedAt: time.Now().UTC()})
	}
	status := apps.ReleaseInstallStateInstalled
	installedAt := nowUnixMilliPtr()
	errorMessage := ""
	if err := ms.installRelease(ctx, app, release, "reinstall"); err != nil {
		status = apps.ReleaseInstallStateError
		installedAt = nil
		errorMessage = err.Error()
	}
	lastSeenAt := time.Now().UnixMilli()
	if err := apps.ReportReinstallResult(ms.serverURL, release.ID, status, installedAt, &lastSeenAt, errorMessage, requestedAt); err != nil {
		utils.Errorf("Failed to acknowledge reinstall of release %s: %v", release.ID, err)
	}
}

// performUninstall removes a release.
func (ms *MainService) performUninstall(ctx context.Context, app models.AssignedApp, release models.AssignedRelease) {
	repo := database.DefaultRepository()
	allowed, err := database.ShouldAttemptApp(release.ID)
	if err != nil || !allowed {
		return
	}
	now := time.Now().UTC()
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationUninstalling, "")
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_started", Source: "reconcile", CreatedAt: now})
	if err := ms.apps.Uninstall(ctx, release, ms.serverURL); err != nil {
		message := summarizeError(err)
		_ = database.RecordAppFailure(release.ID)
		_ = repo.UpdateOperationState(ctx, release.ID, database.OperationError, message)
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_failed", Source: "reconcile", Message: message, CreatedAt: time.Now().UTC()})
		failure := recordOperationFailure(ctx, repo, release.ID, database.FailedUninstall, "uninstall failed: "+message)
		ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateError, nil, failure.Error())
		return
	}
	_ = database.ResetAppFailures(release.ID)
	_ = repo.ClearOperationFailure(ctx, release.ID)
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationIdle, "")
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "uninstall_succeeded", Source: "reconcile", CreatedAt: time.Now().UTC()})
	ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateUninstalled, nil, "")
}

// performUpdate upgrades an installed release when an update is due. A failed update is reported as ERROR
// although the previous version usually stays installed, so that the failure is visible on the hub.
func (ms *MainService) performUpdate(ctx context.Context, app models.AssignedApp, release models.AssignedRelease) {
	repo := database.DefaultRepository()
	now := time.Now().UTC()
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationUpgrading, "")
	result, err := ms.apps.Update(ctx, release, ms.serverURL)
	if err != nil {
		message := summarizeError(err)
		if result.Attempted {
			_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "update_started", Source: "reconcile", CreatedAt: now})
		}
		_ = repo.UpdateOperationState(ctx, release.ID, database.OperationError, message)
		_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "update_failed", Source: "reconcile", Message: message, CreatedAt: time.Now().UTC()})
		failure := recordOperationFailure(ctx, repo, release.ID, database.FailedUpdate, "update failed: "+message)
		ms.reportReleaseInstallState(release.ID, apps.ReleaseInstallStateError, nil, failure.Error())
		return
	}
	if !result.Attempted {
		_ = repo.UpdateOperationState(ctx, release.ID, database.OperationIdle, "")
		return
	}

	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "update_started", Source: "reconcile", CreatedAt: now})
	_ = repo.UpdateOperationState(ctx, release.ID, database.OperationIdle, "")
	_ = repo.ClearOperationFailure(ctx, release.ID)
	_ = repo.AppendAppEvent(ctx, database.AppEvent{ReleaseID: release.ID, AppID: app.ID, EventType: "update_succeeded", Source: "reconcile", CreatedAt: time.Now().UTC()})
}

// recordOperationFailure stores the failure so later detection keeps reporting it, and returns it as an error.
func recordOperationFailure(ctx context.Context, repo *database.SQLiteRepository, releaseID string, operation database.FailedOperation, message string) error {
	_ = repo.RecordOperationFailure(ctx, releaseID, database.OperationFailure{Operation: operation, Message: message})
	return errors.New(message)
}

func summarizeError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 500 {
		return message[:500]
	}
	return message
}

func (ms *MainService) RunSync(ctx context.Context, kind database.SyncKind) (synccoordinator.Result, error) {
	switch kind {
	case database.SyncDevice:
		result, err := ms.SyncComputerOnce(ctx)
		return synccoordinator.Result{Details: result}, err
	case database.SyncAppsStatus:
		result, err := ms.RefreshAssignedApplicationStates(ctx)
		status := database.SyncSuccess
		if result.Errors > 0 {
			status = database.SyncPartial
		}
		return synccoordinator.Result{Status: status, Details: result}, err
	case database.SyncAppsReconcile:
		result, err := ms.ReconcileAssignedApplications(ctx)
		status := database.SyncSuccess
		if result.Errors > 0 {
			status = database.SyncPartial
		}
		return synccoordinator.Result{Status: status, Details: result}, err
	case database.SyncFull:
		device, deviceErr := ms.SyncComputerOnce(ctx)
		appResult, appErr := ms.ReconcileAssignedApplications(ctx)
		details := map[string]any{"device": device, "applications": appResult}
		if deviceErr != nil || appErr != nil {
			details["device_error"] = errorString(deviceErr)
			details["applications_error"] = errorString(appErr)
			return synccoordinator.Result{Status: database.SyncPartial, Details: details}, fmt.Errorf("one or more synchronization parts failed")
		}
		return synccoordinator.Result{Status: database.SyncSuccess, Details: details}, nil
	default:
		return synccoordinator.Result{}, synccoordinator.ErrInvalidKind
	}
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return summarizeError(err)
}

func (ms *MainService) StartComputerSyncLoop(ctx context.Context, coordinator *synccoordinator.Coordinator) {
	trigger := func(trigger database.SyncTrigger) {
		if _, _, err := coordinator.Trigger(database.SyncDevice, trigger); err != nil {
			utils.Errorf("Computer sync trigger failed: %v", err)
		}
	}
	trigger(database.TriggerStartup)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			trigger(database.TriggerAutomatic)
		case <-ctx.Done():
			return
		}
	}
}

func (ms *MainService) StartApplicationSyncLoop(ctx context.Context, coordinator *synccoordinator.Coordinator) {
	trigger := func(trigger database.SyncTrigger) {
		if _, _, err := coordinator.Trigger(database.SyncAppsReconcile, trigger); err != nil {
			utils.Errorf("Application sync trigger failed: %v", err)
		}
	}
	trigger(database.TriggerStartup)
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			trigger(database.TriggerAutomatic)
		case <-ctx.Done():
			return
		}
	}
}
