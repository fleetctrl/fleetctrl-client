// Package events receives server-sent events from the hub.
package events

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var errIdle = errors.New("no data from the hub")

// Listen opens an event stream and calls onEvent with the name of every event
// until the stream ends, which always returns an error. The hub sends a
// comment at least every 25 seconds, so a stream that is silent for idle was
// lost or is held back by a proxy.
//
// The client must not have a timeout, because it would also limit the stream.
func Listen(ctx context.Context, client *http.Client, url string, idle time.Duration, onEvent func(name string)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	watchdog := time.AfterFunc(idle, func() { cancel(errIdle) })
	defer watchdog.Stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	res, err := client.Do(req)
	if err != nil {
		return causeOr(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("event stream returned %s", res.Status)
	}

	name := ""
	lines := bufio.NewScanner(res.Body)
	for lines.Scan() {
		watchdog.Reset(idle)
		line := lines.Text()
		if line == "" {
			if name != "" {
				onEvent(name)
			}
			name = ""
		} else if value, ok := strings.CutPrefix(line, "event:"); ok {
			name = strings.TrimSpace(value)
		}
	}
	if err := lines.Err(); err != nil {
		return causeOr(ctx, err)
	}
	return errors.New("event stream closed by the hub")
}

// causeOr returns the reason a context was cancelled for, or err if it was not.
func causeOr(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}
