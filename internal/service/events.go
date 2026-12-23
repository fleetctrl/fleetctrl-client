package service

import (
	"context"
	"math/rand/v2"
	"net/http"
	"time"

	"KiskaLE/RustDesk-ID/internal/events"
	"KiskaLE/RustDesk-ID/internal/utils"
)

const (
	streamIdleTimeout = time.Minute
	minStreamBackoff  = 5 * time.Second
	maxStreamBackoff  = 2 * time.Minute
	// Spreads out the clients that lose their streams together when the hub
	// restarts. It must stay below the 10 seconds after which the hub shows a
	// disconnected computer as offline.
	maxReconnectDelay = 3 * time.Second
)

// StartEventLoop keeps an event stream to the hub open, so that tasks start
// right away instead of at the next poll. Polling continues without it.
func (ms *MainService) StartEventLoop(ctx context.Context) {
	// Same authentication as http.DefaultClient, without its timeout.
	client := &http.Client{Transport: http.DefaultClient.Transport}
	backoff := minStreamBackoff
	for {
		received := false
		err := events.Listen(ctx, client, ms.serverURL+"/events", streamIdleTimeout, func(name string) {
			received = true
			if name == "tasks" {
				ms.notifyTasks()
			}
		})
		if ctx.Err() != nil {
			return
		}
		if received {
			backoff = minStreamBackoff
		}
		if !sleep(ctx, rand.N(maxReconnectDelay)) {
			return
		}
		// The hub takes a lost stream for a shutdown. A heartbeat proves otherwise
		// even if the stream cannot be opened again.
		heartbeatErr := ms.HeartbeatOnce(ctx)
		if received && heartbeatErr == nil {
			continue
		}
		utils.Errorf("Event stream unavailable, retrying in %v: %v", backoff, err)
		if !sleep(ctx, backoff/2+rand.N(backoff)) {
			return
		}
		backoff = min(backoff*2, maxStreamBackoff)
	}
}

// notifyTasks makes the task loop poll the hub now.
func (ms *MainService) notifyTasks() {
	select {
	case ms.tasksChanged <- struct{}{}:
	default: // a poll is already requested
	}
}

// sleep reports whether the whole duration passed before ctx was cancelled.
func sleep(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
