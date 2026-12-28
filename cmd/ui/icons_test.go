package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"KiskaLE/RustDesk-ID/internal/database"
	"KiskaLE/RustDesk-ID/internal/ipc/protocol"
	"github.com/stretchr/testify/require"
)

type testIconPipe struct{ handler *protocol.Handler }

func (p testIconPipe) Call(ctx context.Context, method string, params, result any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	response := p.handler.Handle(ctx, protocol.Request{Version: protocol.Version, RequestID: "1", Method: method, Params: raw})
	if !response.OK {
		return errors.New(response.Error.Message)
	}
	encoded, err := json.Marshal(response.Result)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, result)
}

func TestLocalIconRoute(t *testing.T) {
	ctx := context.Background()
	repo, err := database.Open(filepath.Join(t.TempDir(), "client.db"))
	require.NoError(t, err)
	defer repo.Close()
	states := []database.ManagedAppState{{ReleaseID: "r", AppID: "a", DesiredAction: "install", AssignType: "include", IconFileID: "current"}}
	require.NoError(t, repo.UpsertAssignedApps(ctx, states, time.Now()))
	data := []byte("cached icon")
	require.NoError(t, repo.StoreAppIcon(ctx, "current", data))
	pipe := testIconPipe{&protocol.Handler{Repository: repo}}
	handler := appIconHandler(pipe)
	read := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	var apps []database.ManagedAppState
	require.NoError(t, pipe.Call(ctx, "list_apps", nil, &apps))
	require.Len(t, apps, 1)
	response := read("/app-icons/" + apps[0].IconFileID)
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "image/png", response.Header().Get("Content-Type"))
	require.Equal(t, data, response.Body.Bytes())
	require.Equal(t, http.StatusNotFound, read("/app-icons/unknown").Code)
	require.Equal(t, http.StatusNotFound, read("/something-else").Code)
}
