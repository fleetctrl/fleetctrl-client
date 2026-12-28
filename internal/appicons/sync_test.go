package appicons

import (
	"bytes"
	"context"
	"database/sql"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"KiskaLE/RustDesk-ID/internal/database"
	"github.com/stretchr/testify/require"
)

func thumbnail(t *testing.T, width int) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, width, 1))))
	return buf.Bytes()
}

func TestCacheTracksVisibleAssignments(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "client.db")
	repo, err := database.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, repo.Close()) }()
	app := database.ManagedAppState{AppID: "editor", ReleaseID: "v1", InstallerType: "win32", DesiredAction: "install", AssignType: "include", IconFileID: "icon1"}
	assign := func() { require.NoError(t, repo.UpsertAssignedApps(ctx, []database.ManagedAppState{app}, time.Now())) }
	visible := func() string {
		rows, err := repo.ListManagedApps(ctx)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		return rows[0].IconFileID
	}
	data := thumbnail(t, 96)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/apps/icon/v1/icon1", "/api/apps/icon/v2/icon2":
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	syncIcons := func() { Sync(ctx, repo, server.URL+"/api") }
	assign()
	require.Empty(t, visible())
	syncIcons()
	require.Equal(t, "icon1", visible())
	require.NoError(t, repo.Close())
	repo, err = database.Open(path)
	require.NoError(t, err)
	app.ReleaseID = "v2"
	assign()
	syncIcons()
	require.Equal(t, int32(1), requests.Load())
	cached, err := repo.GetAppIcon(ctx, "icon1")
	require.NoError(t, err)
	require.Equal(t, data, cached)

	app.IconFileID = "icon2"
	assign()
	require.Empty(t, visible())
	// A late download cannot bring back the old icon.
	require.NoError(t, repo.StoreAppIcon(ctx, "icon1", data))
	_, err = repo.GetAppIcon(ctx, "icon1")
	require.ErrorIs(t, err, sql.ErrNoRows)
	syncIcons()
	require.Equal(t, "icon2", visible())

	app.DesiredAction = "uninstall"
	assign()
	syncIcons()
	require.Empty(t, visible())
	require.Equal(t, int32(2), requests.Load())
	app.DesiredAction = "install"
	assign()
	syncIcons()
	require.Equal(t, "icon2", visible())
	app.IconFileID = ""
	assign()
	require.Empty(t, visible())
	_, err = repo.GetAppIcon(ctx, "icon2")
	require.ErrorIs(t, err, sql.ErrNoRows)
	app.IconFileID = "icon2"
	assign()
	syncIcons()
	require.NoError(t, repo.UpsertAssignedApps(ctx, nil, time.Now()))
	_, err = repo.GetAppIcon(ctx, "icon2")
	require.ErrorIs(t, err, sql.ErrNoRows)
}

func TestDownloadRejectsUnavailableOrInvalidIcons(t *testing.T) {
	valid := thumbnail(t, 96)
	for name, payload := range map[string][]byte{
		"missing": nil, "invalid": []byte("not an image"), "truncated": valid[:len(valid)-10],
		"oversized": append(valid, make([]byte, maxSize)...), "wide": thumbnail(t, 513),
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if payload == nil {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(payload)
			}))
			defer server.Close()
			_, err := download(context.Background(), server.URL, database.PendingIcon{ReleaseID: "release", FileID: "icon"})
			require.Error(t, err)
		})
	}
}
