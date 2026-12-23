package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"KiskaLE/RustDesk-ID/internal/database"

	"github.com/stretchr/testify/assert"
)

// A lost stream is followed by a heartbeat, so the hub does not take it for a
// shutdown, and by a new stream.
func TestEventLoopRequestsPollAndReconnects(t *testing.T) {
	requests := make(chan string, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.URL.Path
		if r.URL.Path == "/events" {
			fmt.Fprint(w, "event: tasks\ndata: {}\n\n")
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	ms := NewMainService(nil, server.URL, nil)
	go func() { defer close(done); ms.StartEventLoop(ctx) }()
	for _, want := range []string{"/events", "/computer/heartbeat", "/events"} {
		select {
		case got := <-requests:
			assert.Equal(t, want, got)
		case <-time.After(2 * maxReconnectDelay):
			t.Fatalf("missing request to %s", want)
		}
	}
	select {
	case <-ms.tasksChanged:
	case <-time.After(time.Second):
		t.Fatal("the event did not request a poll")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("event loop did not stop")
	}
}

func TestSyncFailure(t *testing.T) {
	assert.Equal(t, "inventory: a; applications: b", syncFailure(database.SyncRun{
		DetailsJSON: `{"device_error":"a","applications_error":"b"}`, ErrorMessage: "generic",
	}))
	assert.Equal(t, "generic", syncFailure(database.SyncRun{DetailsJSON: `{"device":{}}`, ErrorMessage: "generic"}))
	assert.Equal(t, "synchronization ended as interrupted", syncFailure(database.SyncRun{Status: database.SyncInterrupted}))
}
