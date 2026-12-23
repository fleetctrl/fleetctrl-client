package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestPoll(t *testing.T) {
	for _, tt := range []struct {
		action    string
		claimCode int
		runErr    error
		want      []string
	}{
		{"RESTART", 200, nil, []string{"IN_PROGRESS", "/r", "SUCCESS"}},
		{"SHUTDOWN", 200, nil, []string{"IN_PROGRESS", "/s", "SUCCESS"}},
		{"SHUTDOWN", 200, errors.New("denied"), []string{"IN_PROGRESS", "/s", "ERROR"}},
		{"RESTART", 409, nil, []string{"IN_PROGRESS"}},
		{"SET_PASSWD", 200, nil, nil},
	} {
		t.Run(tt.action, func(t *testing.T) {
			var events []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /tasks":
					fmt.Fprintf(w, `{"tasks":[{"id":"abc","task":%q,"status":"PENDING"}]}`, tt.action)
				case "PATCH /task/abc":
					var report map[string]string
					if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
						t.Error(err)
					}
					events = append(events, report["status"])
					if report["status"] == "ERROR" && report["error"] != "denied" {
						t.Error(report)
					}
					w.WriteHeader(tt.claimCode)
					fmt.Fprint(w, `{"status":"ok"}`)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			err := poll(context.Background(), server.URL, actions{power: func(flag string) error {
				events = append(events, flag)
				return tt.runErr
			}})
			if (err != nil) != (tt.claimCode != 200) || !slices.Equal(events, tt.want) {
				t.Fatalf("got %v, %v, want %v", events, err, tt.want)
			}
		})
	}
}

// A long synchronization reports its result later and does not hold up a restart.
func TestPollSynchronizesInBackground(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want string
	}{
		{nil, "/task/sync SUCCESS "},
		{errors.New("winget failed"), "/task/sync ERROR winget failed"},
	} {
		t.Run(tt.want, func(t *testing.T) {
			events := make(chan string, 10)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					fmt.Fprint(w, `{"tasks":[{"id":"sync","task":"SYNC","status":"PENDING"},{"id":"off","task":"RESTART","status":"PENDING"}]}`)
					return
				}
				var report map[string]string
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					t.Error(err)
				}
				events <- r.URL.Path + " " + report["status"] + " " + report["error"]
				fmt.Fprint(w, `{"status":"ok"}`)
			}))
			defer server.Close()

			finish := make(chan struct{})
			err := poll(context.Background(), server.URL, actions{
				power: func(string) error { return nil },
				sync: func(ctx context.Context) error {
					if _, limited := ctx.Deadline(); limited {
						t.Error("synchronization is limited by the poll timeout")
					}
					<-finish
					return tt.err
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			close(finish)
			for _, want := range []string{"/task/sync IN_PROGRESS ", "/task/off IN_PROGRESS ", "/task/off SUCCESS ", tt.want} {
				select {
				case got := <-events:
					if got != want {
						t.Fatalf("got %q, want %q", got, want)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("missing %q", want)
				}
			}
		})
	}
}
