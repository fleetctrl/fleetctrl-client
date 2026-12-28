package protocol

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	"KiskaLE/RustDesk-ID/internal/database"
	synccoordinator "KiskaLE/RustDesk-ID/internal/sync"

	"github.com/stretchr/testify/require"
)

type handlerRepo struct {
	apps []database.ManagedAppState
	runs []database.SyncRun
}

func (r *handlerRepo) BeginSyncRun(context.Context, database.SyncRun) error  { return nil }
func (r *handlerRepo) UpdateSyncRun(context.Context, database.SyncRun) error { return nil }
func (r *handlerRepo) GetSyncRun(context.Context, string) (database.SyncRun, error) {
	if len(r.runs) > 0 {
		return r.runs[0], nil
	}
	return database.SyncRun{}, nil
}
func (r *handlerRepo) GetLatestSyncRuns(context.Context) ([]database.SyncRun, error) {
	return r.runs, nil
}
func (r *handlerRepo) InterruptActiveSyncRuns(context.Context, time.Time) error { return nil }
func (r *handlerRepo) PruneSyncRuns(context.Context) error                      { return nil }
func (r *handlerRepo) PruneAppEvents(context.Context) error                     { return nil }
func (r *handlerRepo) UpsertAssignedApps(context.Context, []database.ManagedAppState, time.Time) error {
	return nil
}
func (r *handlerRepo) UpdateDetectionState(context.Context, string, database.DetectionStatus, time.Time, string) error {
	return nil
}
func (r *handlerRepo) UpdateOperationState(context.Context, string, database.OperationStatus, string) error {
	return nil
}
func (r *handlerRepo) MarkInstalledByClient(context.Context, string, time.Time) error { return nil }
func (r *handlerRepo) ListManagedApps(context.Context) ([]database.ManagedAppState, error) {
	return r.apps, nil
}
func (r *handlerRepo) AppendAppEvent(context.Context, database.AppEvent) error { return nil }
func (r *handlerRepo) GetAppIcon(context.Context, string) ([]byte, error) {
	return nil, sql.ErrNoRows
}
func (r *handlerRepo) GetAppEvents(context.Context, string, int) ([]database.AppEvent, error) {
	return nil, nil
}

func TestHandlerRejectsUnsupportedVersionAndUnsafeSyncKind(t *testing.T) {
	repo := &handlerRepo{}
	coordinator := synccoordinator.NewCoordinator(context.Background(), repo, func(context.Context, database.SyncKind) (synccoordinator.Result, error) {
		return synccoordinator.Result{}, nil
	})
	handler := &Handler{Repository: repo, Coordinator: coordinator}

	response := handler.Handle(context.Background(), Request{Version: 99, RequestID: "one", Method: "ping"})
	require.False(t, response.OK)
	require.Equal(t, UnsupportedVersion, response.Error.Code)

	params, err := json.Marshal(TriggerSyncParams{Kind: database.SyncAppsReconcile})
	require.NoError(t, err)
	response = handler.Handle(context.Background(), Request{Version: Version, RequestID: "two", Method: "trigger_sync", Params: params})
	require.False(t, response.OK)
	require.Equal(t, InvalidRequest, response.Error.Code)
}

func TestOverviewNeverExposesServerCredentialsOrPath(t *testing.T) {
	now := time.Now().UTC()
	repo := &handlerRepo{runs: []database.SyncRun{{ID: "run", Status: database.SyncSuccess, CreatedAt: now}}}
	handler := &Handler{Repository: repo, ServerURL: "https://user:secret@fleet.example.test/api/private?token=x"}
	response := handler.Handle(context.Background(), Request{Version: Version, RequestID: "one", Method: "get_overview"})
	require.True(t, response.OK)
	overview := response.Result.(Overview)
	require.Equal(t, "https://fleet.example.test", overview.ServerURL)
	require.NotNil(t, overview.LastSuccess)
}

func TestOnlyAdminPipeCanManageEnrollment(t *testing.T) {
	controller, err := enrollment.New(t.Context(), enrollment.Config{Name: "PC", ServerURL: "https://hub/internal/api"}, nil, nil)
	require.NoError(t, err)
	handler := &Handler{Enrollment: controller}
	req := Request{Version: Version, RequestID: "1", Method: "get_enrollment"}
	public := handler.Handle(t.Context(), req).Result.(EnrollmentStatus)
	require.False(t, public.CanManage)
	require.Equal(t, "https://hub", public.ServerURL)
	admin := handler.HandleAdmin(t.Context(), req).Result.(EnrollmentStatus)
	require.True(t, admin.CanManage)
	require.Equal(t, "https://hub/internal/api", admin.ServerURL)
	for _, method := range []string{"start_enrollment", "cancel_enrollment", "trigger_sync"} {
		req.Method = method
		req.Params = json.RawMessage(`{"url":"https://other.example","key":"sensitive","kind":"full"}`)
		result := handler.Handle(t.Context(), req)
		require.False(t, result.OK)
		raw, _ := json.Marshal(result)
		require.NotContains(t, string(raw), "sensitive")
	}
	require.Equal(t, "idle", controller.Status().Phase)
}

func TestOverviewIncludesBoundedRecentRuns(t *testing.T) {
	runs := make([]database.SyncRun, 21)
	runs[0] = database.SyncRun{ID: "first", Status: database.SyncRunning, DetailsJSON: "large"}
	runs[1] = database.SyncRun{ID: "long", ErrorMessage: strings.Repeat("č", 3000)}
	runs[19] = database.SyncRun{ID: "last", Status: database.SyncError, ErrorMessage: "offline"}
	runs[20] = database.SyncRun{ID: "older", Status: database.SyncSuccess}
	handler := &Handler{Repository: &handlerRepo{runs: runs}}
	response := handler.Handle(t.Context(), Request{Version: Version, RequestID: "one", Method: "get_overview"})
	require.True(t, response.OK)
	overview := response.Result.(Overview)
	require.Len(t, overview.RecentRuns, 20)
	require.Equal(t, "first", overview.RecentRuns[0].ID)
	require.Empty(t, overview.RecentRuns[0].DetailsJSON)
	require.Equal(t, "large", runs[0].DetailsJSON)
	require.Equal(t, strings.Repeat("č", 1024)+"…", overview.RecentRuns[1].ErrorMessage)
	require.Equal(t, "offline", overview.RecentRuns[19].ErrorMessage)
	require.Equal(t, "older", overview.LastSuccess.ID)
}
