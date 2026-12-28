package protocol

import (
	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/database"
	synccoordinator "KiskaLE/RustDesk-ID/internal/sync"
)

type Handler struct {
	mu         sync.RWMutex
	Enrollment *enrollment.Controller
	Repository interface {
		database.Repository
		GetAppIcon(context.Context, string) ([]byte, error)
	}
	Coordinator *synccoordinator.Coordinator
	ServerURL   string
}

func (h *Handler) EnableSync(coordinator *synccoordinator.Coordinator) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Coordinator = coordinator
}

func (h *Handler) Handle(ctx context.Context, request Request) Response {
	return h.handle(ctx, request, false)
}

// HandleAdmin is only dispatched by the separate SYSTEM/Administrators pipe.
func (h *Handler) HandleAdmin(ctx context.Context, request Request) Response {
	return h.handle(ctx, request, true)
}

func (h *Handler) handle(ctx context.Context, request Request, admin bool) Response {
	response := Response{Version: Version, RequestID: request.RequestID}
	fail := func(code ErrorCode, message string) Response {
		response.Error = &Error{Code: code, Message: message}
		return response
	}
	if request.Version != Version {
		return fail(UnsupportedVersion, "Nekompatibilní verze rozhraní služby.")
	}
	if strings.TrimSpace(request.RequestID) == "" {
		return fail(InvalidRequest, "Chybí identifikátor požadavku.")
	}
	h.mu.RLock()
	coordinator := h.Coordinator
	h.mu.RUnlock()
	serverURL := h.ServerURL
	if h.Enrollment != nil {
		serverURL = h.Enrollment.Status().ServerURL
	}
	switch request.Method {
	case "get_enrollment", "start_enrollment", "cancel_enrollment":
		if h.Enrollment == nil {
			return fail(ServiceNotReady, "Registrace není dostupná.")
		}
		if request.Method != "get_enrollment" && !admin {
			return fail(InvalidRequest, "Spusťte FleetCtrl jako správce.")
		}
		state := h.Enrollment.Status()
		switch request.Method {
		case "start_enrollment":
			var p EnrollParams
			if json.Unmarshal(request.Params, &p) != nil {
				return fail(InvalidRequest, "Neplatné parametry registrace.")
			}
			var err error
			state, err = h.Enrollment.Start(p.URL, p.Key)
			if err != nil {
				return fail(InvalidRequest, err.Error())
			}
		case "cancel_enrollment":
			var p CancelParams
			if json.Unmarshal(request.Params, &p) != nil {
				return fail(InvalidRequest, "Neplatné parametry žádosti.")
			}
			if err := h.Enrollment.Cancel(p.Attempt); err != nil {
				return fail(InvalidRequest, err.Error())
			}
			state = h.Enrollment.Status()
		}
		if !admin {
			state = enrollment.State{Phase: state.Phase, Name: state.Name, ServerURL: publicServerURL(state.ServerURL)}
		}
		response.OK, response.Result = true, EnrollmentStatus{State: state, CanManage: admin}

	case "ping":
		response.OK = true
		response.Result = Ping{ServiceVersion: consts.Version, ProtocolVersion: Version}
	case "get_overview":
		runs, err := h.Repository.GetLatestSyncRuns(ctx)
		if err != nil {
			return fail(DatabaseUnavailable, "Stav synchronizace nyní nelze načíst.")
		}
		overview := Overview{ServiceAvailable: true, ServiceVersion: consts.Version, ServerURL: publicServerURL(serverURL), CheckedAt: time.Now().UTC()}
		for i := range runs {
			run := runs[i]
			if i < 20 {
				// Keep the activity feed small. Full diagnostics remain available by run ID.
				summary := run
				summary.DetailsJSON = ""
				const maxErrorBytes = 2048
				if len(summary.ErrorMessage) > maxErrorBytes {
					summary.ErrorMessage = strings.ToValidUTF8(summary.ErrorMessage[:maxErrorBytes], "") + "…"
				}
				overview.RecentRuns = append(overview.RecentRuns, summary)
			}
			if overview.LastAttempt == nil {
				overview.LastAttempt = &run
			}
			if overview.CurrentRun == nil && (run.Status == database.SyncQueued || run.Status == database.SyncRunning) {
				overview.CurrentRun = &run
			}
			if overview.LastSuccess == nil && run.Status == database.SyncSuccess {
				overview.LastSuccess = &run
			}
			if overview.LastError == nil && (run.Status == database.SyncError || run.Status == database.SyncPartial) {
				overview.LastError = &run
			}
		}
		response.OK, response.Result = true, overview
	case "list_apps":
		apps, err := h.Repository.ListManagedApps(ctx)
		if err != nil {
			return fail(DatabaseUnavailable, "Seznam aplikací nyní nelze načíst.")
		}
		visible := make([]database.ManagedAppState, 0, len(apps))
		for _, app := range apps {
			if app.DesiredAction == "uninstall" {
				continue
			}
			visible = append(visible, app)
		}
		response.OK, response.Result = true, visible
	case "get_app_icon":
		var params AppIconParams
		if json.Unmarshal(request.Params, &params) != nil || strings.TrimSpace(params.FileID) == "" || len(params.FileID) > 128 {
			return fail(InvalidRequest, "Neplatný identifikátor ikony.")
		}
		icon, err := h.Repository.GetAppIcon(ctx, params.FileID)
		if err != nil {
			return fail(DatabaseUnavailable, "Ikona není dostupná.")
		}
		response.OK, response.Result = true, icon
	case "get_app_events":
		var params AppEventsParams
		if json.Unmarshal(request.Params, &params) != nil || strings.TrimSpace(params.ReleaseID) == "" {
			return fail(InvalidRequest, "Neplatný požadavek na historii aplikace.")
		}
		events, err := h.Repository.GetAppEvents(ctx, params.ReleaseID, params.Limit)
		if err != nil {
			return fail(DatabaseUnavailable, "Historii aplikace nyní nelze načíst.")
		}
		response.OK, response.Result = true, events
	case "trigger_sync":
		if coordinator == nil {
			return fail(ServiceNotReady, "Služba čeká na připojení k Hubu.")
		}
		var params TriggerSyncParams
		if json.Unmarshal(request.Params, &params) != nil || (params.Kind != database.SyncFull && params.Kind != database.SyncDevice && params.Kind != database.SyncAppsStatus) {
			return fail(InvalidRequest, "Tento typ synchronizace nelze ručně spustit.")
		}
		run, duplicate, err := coordinator.Trigger(params.Kind, database.TriggerManual)
		if err != nil {
			return fail(InternalError, "Synchronizaci se nepodařilo zařadit.")
		}
		response.OK, response.Result = true, run
		if duplicate {
			// Returning the existing run is intentional and keeps repeated clicks idempotent.
			response.Result = run
		}
	case "get_sync_run":
		if coordinator == nil {
			return fail(ServiceNotReady, "Služba čeká na připojení k Hubu.")
		}
		var params GetSyncRunParams
		if json.Unmarshal(request.Params, &params) != nil || strings.TrimSpace(params.ID) == "" {
			return fail(InvalidRequest, "Neplatný identifikátor synchronizace.")
		}
		run, err := coordinator.GetRun(ctx, params.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return fail(InvalidRequest, "Synchronizace nebyla nalezena.")
		}
		if err != nil {
			return fail(DatabaseUnavailable, "Stav synchronizace nyní nelze načíst.")
		}
		response.OK, response.Result = true, run
	default:
		return fail(InvalidRequest, "Neznámá operace.")
	}
	return response
}

func publicServerURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}
