package updater

import (
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/utils"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Older hubs do not implement status reporting. Never block installation on it.
func (u *Updater) report(a attempt, status string, message string) bool {
	if !u.reporting || a.ID == "" {
		return false
	}
	if len(message) > 240 {
		message = message[:240]
	}
	body := map[string]any{"id": a.ID, "status": status, "message": message}
	if status == "failed" {
		body["retryAt"] = a.NotBefore.UnixMilli()
	}
	data, err := json.Marshal(body)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.serverURL+"/client/status", bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		utils.Errorf("Update status: %v", err)
		return false
	}
	defer res.Body.Close()
	// An older Hub or a completed rollout has no use for this report.
	return res.StatusCode == http.StatusOK || res.StatusCode == http.StatusBadRequest || res.StatusCode == http.StatusNotFound
}

// Called only after an authenticated response. A service restart alone
// cannot establish that the updated client can still reach its Hub.
func (u *Updater) confirmStartup() {
	u.mu.Lock()
	a := u.pending
	if a.ID == "" || u.updating || time.Now().Before(u.retryReport) {
		u.mu.Unlock()
		return
	}
	u.pending = attempt{}
	u.mu.Unlock()
	go func() {
		status, message := "installed", ""
		if a.Version != consts.Version {
			if compareVersions(a.Version, consts.Version) < 0 {
				return
			}
			status, message = "failed", "Previous client running after update attempt"
		}
		if !u.report(a, status, message) {
			u.mu.Lock()
			if u.last.Hash == a.Hash && u.last.Count == a.Count {
				u.pending = a
				u.retryReport = time.Now().Add(time.Minute)
			}
			u.mu.Unlock()
		}
	}()
}
