package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	consts "KiskaLE/RustDesk-ID/internal/const"
	"github.com/stretchr/testify/require"
)

const unknownKey = `{"error":"Unknown device jkt"}`

func useMachineKey(t *testing.T) {
	original := consts.ProgramDataDir
	consts.ProgramDataDir = t.TempDir()
	t.Cleanup(func() { consts.ProgramDataDir = original })
	_, err := MachineStore{}.PrepareKey()
	require.NoError(t, err)
}

func TestRestoreSessionRecognizesOnlyUnknownDevice(t *testing.T) {
	useMachineKey(t)
	require.NoError(t, SaveRefershToken("stale", consts.ProgramDataDir+"/tokens", "refresh_token.txt"))
	for name, tt := range map[string]struct {
		status  int
		body    string
		unknown bool
	}{
		"removed from hub": {401, unknownKey, true},
		"wrong clock":      {401, `{"error":"Stale DPoP proof"}`, false},
		"proxy login":      {401, "<html>", false},
		"proxy route":      {404, unknownKey, false},
		"hub down":         {503, unknownKey, false},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token/refresh" {
					http.Error(w, `{"error":"Invalid refresh token"}`, 401)
					return
				}
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer server.Close()
			_, err := NewAuthService(server.URL).RestoreSession()
			require.Error(t, err)
			if tt.unknown {
				require.ErrorIs(t, err, ErrNotRegistered)
			} else {
				require.NotErrorIs(t, err, ErrNotRegistered)
			}
		})
	}
}

func TestTransportReportsRemovedDeviceOnce(t *testing.T) {
	useMachineKey(t)
	var recoveries, rejections atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			return
		case "/token/recover":
			recoveries.Add(1)
			w.WriteHeader(401)
			io.WriteString(w, unknownKey)
		default:
			w.WriteHeader(401)
		}
	}))
	defer server.Close()
	client := &http.Client{Transport: &AuthTransport{
		Base:       http.DefaultTransport,
		Tokens:     &Tokens{AccessToken: "old", RefreshToken: "old"},
		AS:         NewAuthService(server.URL),
		OnRejected: func() { rejections.Add(1) },
	}}
	for range 2 {
		_, err := client.Get(server.URL + "/tasks")
		require.ErrorIs(t, err, ErrNotRegistered)
	}
	require.EqualValues(t, 1, recoveries.Load())
	require.EqualValues(t, 1, rejections.Load())
}
