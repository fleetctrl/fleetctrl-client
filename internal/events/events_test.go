package events

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func serve(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

func TestListenReportsEventsUntilTheStreamCloses(t *testing.T) {
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, ": keep-alive\n\nevent: tasks\ndata: {}\n\ndata: unnamed\n\nevent:other\ndata: 1\ndata: 2\n\nevent: unfinished\n")
	})
	var names []string
	err := Listen(context.Background(), http.DefaultClient, url, time.Second, func(name string) { names = append(names, name) })
	if err == nil || !slices.Equal(names, []string{"tasks", "other"}) {
		t.Fatalf("got %q, %v", names, err)
	}
}

func TestListenRejectsOtherResponses(t *testing.T) {
	url := serve(t, http.NotFound)
	if err := Listen(context.Background(), http.DefaultClient, url, time.Second, func(string) {}); err == nil {
		t.Fatal("accepted a 404 response")
	}
}

// Keep-alive comments extend the stream, silence ends it.
func TestListenGivesUpOnSilentStream(t *testing.T) {
	const idle = 200 * time.Millisecond
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		for range 4 {
			fmt.Fprint(w, ": keep-alive\n\n")
			w.(http.Flusher).Flush()
			time.Sleep(idle / 2)
		}
		fmt.Fprint(w, "event: late\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	received := false
	err := Listen(context.Background(), http.DefaultClient, url, idle, func(string) { received = true })
	if !errors.Is(err, errIdle) || !received {
		t.Fatalf("got %v, event received: %v", err, received)
	}
}

func TestListenStopsWithContext(t *testing.T) {
	url := serve(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "event: tasks\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	err := Listen(ctx, http.DefaultClient, url, time.Minute, func(string) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}
