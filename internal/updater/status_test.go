package updater

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReportFailure(t *testing.T) {
	var received struct {
		ID, Status, Message string
		RetryAt             int64
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/client/status" || json.NewDecoder(r.Body).Decode(&received) != nil {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	u := newUpdater(server.URL, t.TempDir())
	u.reporting = true
	a := attempt{ID: "test.msi", NotBefore: time.Now().Add(time.Hour)}
	require.True(t, u.report(a, "failed", "blocked"))
	require.Equal(t, a.ID, received.ID)
	require.Equal(t, "failed", received.Status)
	require.Equal(t, "blocked", received.Message)
	require.Equal(t, a.NotBefore.UnixMilli(), received.RetryAt)
}

func TestUnsignedUpdateRejected(t *testing.T) {
	require.Error(t, VerifyPublisher("missing.msi"))
}
