package enrollment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const requestID = "1754a68d-ebc3-4f23-a0db-d02641eb813e"
const success = `{"device_id":"device","tokens":{"access_token":"access","refresh_token":"refresh"}}`

func challenge() Challenge {
	return Challenge{ID: requestID, URI: "https://site.test/sign-in/enroll/" + requestID, Code: "WDJB-MJHT", ExpiresAt: time.Now().Add(10 * time.Minute).UnixMilli(), Interval: 1}
}

func TestEndpoint(t *testing.T) {
	for input, want := range map[string]string{
		"https://HUB.example/":          "https://hub.example/api",
		"hub.example/api/":              "https://hub.example/api",
		"http://localhost:3000/api":     "http://localhost:3000/api",
		"https://hub.example/fleet/api": "https://hub.example/fleet/api",
	} {
		got, err := Endpoint(input)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, raw := range []string{"", "https://", "file:///tmp/x", "javascript:alert(1)", "ftp://hub", "https://user:pass@hub", "https://hub?token=secret", "https://hub/#hash"} {
		_, err := Endpoint(raw)
		require.Error(t, err, raw)
	}
}

type memoryStore struct {
	saved   Result
	cleared bool
	key     string
	request *Challenge
}

func (s *memoryStore) PrepareKey() (string, error)     { return "jkt", nil }
func (s *memoryStore) SaveEndpoint(string) error       { return nil }
func (s *memoryStore) SavePendingKey(key string) error { s.key = key; return nil }
func (s *memoryStore) SaveRequest(c *Challenge) error  { s.request = c; return nil }
func (s *memoryStore) SaveIdentity(r Result) error     { s.saved = r; return nil }
func (s *memoryStore) ClearPending() error {
	s.cleared = s.saved.valid()
	s.key = ""
	s.request = nil
	return nil
}

func TestBrowserApprovalLostResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, fmt.Sprintf("proof-%d-http://%s%s", n, r.Host, r.URL.Path), r.Header.Get("DPoP"))
		assert.Empty(t, r.Header.Get("enrollment-token"))
		body, _ := io.ReadAll(r.Body)
		if n == 1 {
			assert.Equal(t, "/api/enroll/requests", r.URL.Path)
			assert.JSONEq(t, `{"name":"PC"}`, string(body))
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(challenge())
			return
		}
		assert.Empty(t, body)
		if n < 5 {
			assert.Equal(t, "/api/enroll/requests/"+requestID, r.URL.Path)
		}
		switch n {
		case 2:
			w.WriteHeader(202)
		case 3:
			w.WriteHeader(201)
			io.WriteString(w, `{"device_id":`)
		case 4:
			io.WriteString(w, `{"status":"completed","device_id":"device"}`)
		case 5:
			assert.Equal(t, "/api/token/recover", r.URL.Path)
			io.WriteString(w, `{"tokens":{"access_token":"access","refresh_token":"refresh"}}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer server.Close()
	store := &memoryStore{}
	var proofs atomic.Int32
	controller, err := New(t.Context(), Config{Name: "PC"}, store, func(url string) (string, error) { return fmt.Sprintf("proof-%d-%s", proofs.Add(1), url), nil })
	require.NoError(t, err)
	require.Equal(t, "idle", controller.Status().Phase)
	_, err = controller.Start(server.URL, "")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.Status().Code == "WDJB-MJHT" }, time.Second, time.Millisecond)
	_, err = controller.Start(server.URL, "another")
	require.Error(t, err)
	select {
	case result := <-controller.Ready():
		require.Equal(t, Result{DeviceID: "device", Tokens: Tokens{"access", "refresh"}}, result)
		require.True(t, store.cleared)
		require.Empty(t, controller.Status().Code)
	case <-time.After(8 * time.Second):
		t.Fatal("enrollment timed out")
	}
}

func testProof(string) (string, error) { return "proof", nil }

func TestSavedKeyClaimsStartupAndPreservesDevice(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/enroll", r.URL.Path)
		assert.Equal(t, "key", r.Header.Get("enrollment-token"))
		raw, _ := io.ReadAll(r.Body)
		assert.JSONEq(t, `{"name":"PC","jkt":"jkt"}`, string(raw))
		w.WriteHeader(201)
		io.WriteString(w, success)
	}))
	defer server.Close()
	store := &memoryStore{}
	controller, err := New(t.Context(), Config{Name: "PC", ServerURL: server.URL, PendingKey: "key"}, store, testProof)
	require.NoError(t, err)
	_, err = controller.Start("another.example", "")
	require.Error(t, err)
	select {
	case result := <-controller.Ready():
		require.Equal(t, "device", result.DeviceID)
		require.True(t, store.cleared)
	case <-time.After(time.Second):
		t.Fatal("key not used")
	}
	require.Equal(t, server.URL+"/api", controller.Status().ServerURL)
	existing, err := New(t.Context(), Config{DeviceID: "device", ServerURL: "https://hub/api", PendingKey: "ignored"}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "device", (<-existing.Ready()).DeviceID)
	_, err = existing.Start("another.example", "key")
	require.Error(t, err)
}

func TestPendingRestartCancelAndExpiry(t *testing.T) {
	c := challenge()
	controller, err := New(t.Context(), Config{PendingRequest: &c, ServerURL: "https://hub/api"}, &memoryStore{}, testProof)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.Status().Phase == "pending" }, time.Second, time.Millisecond)
	require.Error(t, controller.Cancel("other"))
	require.NoError(t, controller.Cancel(controller.Status().Attempt))
	require.Eventually(t, func() bool { return controller.Status().Phase == "cancelled" }, time.Second, time.Millisecond)
	require.Empty(t, controller.Status().URI)
	c.ExpiresAt = time.Now().Add(100 * time.Millisecond).UnixMilli()
	expired, err := New(t.Context(), Config{PendingRequest: &c, ServerURL: "https://hub/api"}, &memoryStore{}, testProof)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return expired.Status().Message == errExpired.Error() }, time.Second, time.Millisecond)
}

func TestPollResponsesAndRedirect(t *testing.T) {
	for _, code := range []int{201, 400, 401, 403, 410, 503, 307} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirect" {
					t.Error("redirect followed")
				}
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(code)
				io.WriteString(w, success)
			}))
			defer server.Close()
			api := API{URL: server.URL, Proof: testProof}
			result, err := api.Poll(context.Background(), requestID)
			if code == 201 {
				require.NoError(t, err)
				require.Equal(t, "device", result.DeviceID)
				return
			}
			require.Error(t, err)
			require.Nil(t, result)
			require.Equal(t, code == 503, err == errUnavailable)
			require.Equal(t, code == 410, err == errExpired)
		})
	}
}

func TestRejectInvalidChallenge(t *testing.T) {
	for _, uri := range []string{"file:///sign-in/enroll/" + requestID, "https://user:pw@site/sign-in/enroll/" + requestID, "https://site/sign-in/enroll/other", "http://site/sign-in/enroll/" + requestID} {
		c := challenge()
		c.URI = uri
		require.Error(t, c.validate("https://hub/api"))
	}
}

func TestManualKeyWithSavedEndpointCanRetry(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) == 1 {
			http.Error(w, "secret key rejected", 400)
			return
		}
		assert.Equal(t, "new-key", r.Header.Get("enrollment-token"))
		w.WriteHeader(201)
		io.WriteString(w, success)
	}))
	defer server.Close()
	store := &memoryStore{}
	controller, err := New(t.Context(), Config{ServerURL: server.URL, Name: "PC"}, store, testProof)
	require.NoError(t, err)
	_, err = controller.Start("", "secret")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.Status().Phase == "failed" }, time.Second, time.Millisecond)
	require.NotContains(t, controller.Status().Message, "secret")
	_, err = controller.Start("", "new-key")
	require.NoError(t, err)
	select {
	case <-controller.Ready():
		require.True(t, store.cleared)
		require.Empty(t, store.key)
		require.Equal(t, "enrolled", controller.Status().Phase)
	case <-time.After(time.Second):
		t.Fatal("retry timed out")
	}
}

func TestOfflineStartupCanBeCancelled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	store := &memoryStore{key: "offline-key"}
	controller, err := New(t.Context(), Config{ServerURL: server.URL, PendingKey: store.key}, store, testProof)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.Status().Message != "" }, time.Second, time.Millisecond)
	require.Equal(t, "starting", controller.Status().Phase)
	require.NoError(t, controller.Cancel(controller.Status().Attempt))
	require.Eventually(t, func() bool { return controller.Status().Phase == "cancelled" }, time.Second, time.Millisecond)
	require.Empty(t, store.key)
}

func TestRejectedDeviceCanEnrollAgain(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		io.WriteString(w, `{"device_id":"new","tokens":{"access_token":"access","refresh_token":"refresh"}}`)
	}))
	defer server.Close()
	store := &memoryStore{}
	controller, err := New(t.Context(), Config{Name: "PC", DeviceID: "old", ServerURL: server.URL}, store, testProof)
	require.NoError(t, err)
	require.Equal(t, "old", (<-controller.Ready()).DeviceID)
	_, err = controller.Start("", "key")
	require.Error(t, err)

	controller.Reject()
	require.Equal(t, State{Phase: "unregistered", Name: "PC", ServerURL: server.URL + "/api"}, controller.Status())
	_, err = controller.Start("", "key")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return controller.Status().Phase == "enrolled" }, time.Second, time.Millisecond)
	require.Equal(t, "new", store.saved.DeviceID)

	// A late answer about the old identity must not hide the new one.
	controller.Reject()
	require.Equal(t, "enrolled", controller.Status().Phase)
	require.Equal(t, "new", (<-controller.Ready()).DeviceID)
}

func TestRestoreAfterRejection(t *testing.T) {
	c := challenge()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(c)
	}))
	defer server.Close()
	endpoint := server.URL + "/api"
	controller, err := New(t.Context(), Config{DeviceID: "device", ServerURL: endpoint}, &memoryStore{}, testProof)
	require.NoError(t, err)
	<-controller.Ready()
	controller.Reject()
	require.False(t, controller.Restore("https://another.example/api"))
	require.True(t, controller.Restore(endpoint))
	require.Equal(t, "enrolled", controller.Status().Phase)

	// An attempt started by the user takes precedence.
	controller.Reject()
	state, err := controller.Start("", "")
	require.NoError(t, err)
	require.True(t, controller.Active())
	require.False(t, controller.Restore(endpoint))
	require.Eventually(t, func() bool { return controller.Status().Phase == "pending" }, time.Second, time.Millisecond)
	require.NoError(t, controller.Cancel(state.Attempt))
	require.Eventually(t, func() bool { return !controller.Active() }, time.Second, time.Millisecond)
	require.True(t, controller.Restore(endpoint))
}
