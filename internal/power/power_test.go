package power

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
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
