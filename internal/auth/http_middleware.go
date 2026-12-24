package auth

import (
	consts "KiskaLE/RustDesk-ID/internal/const"
	"KiskaLE/RustDesk-ID/internal/registry"
	"KiskaLE/RustDesk-ID/internal/updater"
	"KiskaLE/RustDesk-ID/internal/utils"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	winreg "golang.org/x/sys/windows/registry"
)

// AuthTransport is an http.RoundTripper that ensures Authorization and DPoP headers
// are present and valid. It refreshes tokens when close to expiry and retries once on 401.
type AuthTransport struct {
	Base      http.RoundTripper
	Tokens    *Tokens
	AS        *AuthService
	OnRefresh func(Tokens)
	// OnRejected is called once if Hub does not know this device anymore.
	OnRejected func()

	mu sync.Mutex

	// Backoff and concurrency control for refresh/recover
	refreshMu       sync.Mutex
	lastAttempt     time.Time
	backoffDuration time.Duration
	invalidated     bool
	rejected        bool // guarded by refreshMu
}

// activeTransport lets a new enrollment replace the session while requests of
// the previous one are still finishing.
type activeTransport struct{ atomic.Pointer[AuthTransport] }

func (t *activeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.Load().RoundTrip(req)
}

var (
	active     activeTransport
	activeOnce sync.Once
)

// InitHTTPClient configures http.DefaultClient to use AuthTransport.
// Pass current tokens and AuthService for refresh; OnRefresh is called when tokens rotate
// and onRejected when Hub stops recognizing the device. A repeated call replaces the session.
func InitHTTPClient(as *AuthService, tokens *Tokens, onRefresh func(Tokens), onRejected func()) {
	// Underlying transport with TLS verify disabled to match existing utils.Get/Put behavior.
	base := &http.Transport{
		DisableKeepAlives: true, // reduce risk of implicit retries with reused headers
	}
	tr := &AuthTransport{
		Base:       base,
		Tokens:     tokens,
		AS:         as,
		OnRefresh:  onRefresh,
		OnRejected: onRejected,
	}
	active.Store(tr)
	activeOnce.Do(func() {
		http.DefaultClient.Transport = &active
		// Set a single global timeout to avoid per-call races
		http.DefaultClient.Timeout = 10 * time.Minute
	})
}

func (t *AuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}

	// Wait until server is online before attempting the request
	if err := t.waitForServerOnline(req.Context()); err != nil {
		return nil, err
	}

	// Snapshot tokens for this attempt
	at, rt := t.currentTokens()

	// Build request copy with auth headers
	req1 := cloneRequest(req)
	t.setAuthHeaders(req1, at)

	// Bypass middleware for auth/health endpoints to avoid recursion
	// and unintended header overrides (e.g., DPoP on /token/recover).
	if isBypassedPath(req.URL.Path) {
		return base.RoundTrip(req1)
	}

	res, err := base.RoundTrip(req1)
	if err != nil {
		// If server didn't respond, wait until it's online and retry once
		if werr := t.waitForServerOnline(req.Context()); werr == nil {
			reqRetry := cloneRequest(req)
			if req.GetBody != nil {
				if b, gerr := req.GetBody(); gerr == nil {
					reqRetry.Body = b
				}
			}
			t.setAuthHeaders(reqRetry, at)
			return base.RoundTrip(reqRetry)
		}
		return res, err
	}

	// Check for update header on successful responses
	if res.StatusCode >= 200 && res.StatusCode < 400 {
		t.checkForUpdate(res)
	}

	if res.StatusCode != http.StatusUnauthorized {
		return res, nil
	}

	// Potentially stale token – try one refresh and one retry if possible
	// Only retry if body is replayable or nil
	if req.Body != nil && req.GetBody == nil {
		return res, nil
	}

	// Drain and close the first response before retry
	drainAndClose(res.Body)

	if req.Header.Get("Second-Try") == "true" {
		// If already retried, give up
		utils.Errorf("Unable to refresh tokens")
		return nil, errors.New("Unable to refresh tokens")
	}

	// Perform centralized refresh/recover with backoff and concurrency control
	if err := t.ensureFreshTokens(req.Context(), at, rt); err != nil {
		utils.Errorf("Token refresh/recovery failed: %v", err)
		return nil, err
	}

	// Retry with fresh token
	at, _ = t.currentTokens()
	req2 := cloneRequest(req)
	if req.GetBody != nil {
		// recreate body for retry
		b, _ := req.GetBody()
		req2.Body = b
		req2.Header.Add("Second-Try", "true")
	}
	t.setAuthHeaders(req2, at)
	return base.RoundTrip(req2)
}

const (
	minBackoff = 5 * time.Second
	maxBackoff = 15 * time.Minute
)

// ensureFreshTokens attempts to refresh or recover tokens, respecting backoff and
// preventing concurrent attempts.
func (t *AuthTransport) ensureFreshTokens(ctx context.Context, failedAccessToken, failedRefreshToken string) error {
	t.refreshMu.Lock()
	defer t.refreshMu.Unlock()

	// Only a new enrollment helps now, and it brings its own transport.
	if t.rejected {
		return ErrNotRegistered
	}

	// 1. Check if tokens were already refreshed by another goroutine
	currentAT, currentRT := t.currentTokens()
	if (currentAT != "" && currentAT != failedAccessToken) ||
		(currentRT != "" && currentRT != failedRefreshToken) {
		// Already refreshed, just proceed
		return nil
	}

	// 2. Respect backoff
	t.mu.Lock()
	lastAttempt := t.lastAttempt
	backoff := t.backoffDuration
	isInvalidated := t.invalidated
	t.mu.Unlock()

	if isInvalidated {
		// If current refresh token is known to be bad, we skip Refresh and go straight to Recover,
		// but we still respect backoff for the whole auth subsystem.
	}

	if !lastAttempt.IsZero() {
		elapsed := time.Since(lastAttempt)
		if elapsed < backoff {
			remaining := backoff - elapsed
			utils.Infof("Auth backoff active, waiting %v...", remaining)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(remaining):
			}
		}
	}

	// 3. Attempt Refresh (if not invalidated)
	var refreshErr error
	if !isInvalidated {
		refreshErr = t.refreshLocked(failedRefreshToken)
		if refreshErr == nil {
			t.resetBackoff()
			return nil
		}

		if errors.Is(refreshErr, ErrInvalidRefreshToken) {
			utils.Error("Refresh token rejected by server, invalidating...")
			t.mu.Lock()
			t.invalidated = true
			t.mu.Unlock()
		}
	}

	// 4. Attempt Recovery
	utils.Info("Attempting token recovery flow...")
	recoverErr := t.RecoverLocked(ctx)
	if recoverErr == nil {
		t.resetBackoff()
		return nil
	}

	if errors.Is(recoverErr, ErrNotRegistered) {
		t.rejected = true
		if t.OnRejected != nil {
			t.OnRejected()
		}
		return recoverErr
	}

	// 5. Update backoff on failure
	t.increaseBackoff()
	if refreshErr != nil {
		return fmt.Errorf("refresh failed (%v) and recover failed (%v)", refreshErr, recoverErr)
	}
	return recoverErr
}

func (t *AuthTransport) resetBackoff() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastAttempt = time.Now()
	t.backoffDuration = 0
	t.invalidated = false
}

func (t *AuthTransport) increaseBackoff() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastAttempt = time.Now()
	if t.backoffDuration == 0 {
		t.backoffDuration = minBackoff
	} else {
		t.backoffDuration *= 2
		if t.backoffDuration > maxBackoff {
			t.backoffDuration = maxBackoff
		}
	}
}

// waitForServerOnline blocks until the server responds healthy, or context is canceled.
func (t *AuthTransport) waitForServerOnline(ctx context.Context) error {
	if t.AS == nil {
		return nil
	}
	backoff := 60 * time.Second
	healthURL := t.AS.serverURL + "/health"
	client := &http.Client{Transport: t.Base, Timeout: 10 * time.Second}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if resp, err := client.Do(req); err == nil {
			if resp.StatusCode == http.StatusOK {
				// capture server time skew if Date header is present
				t.AS.updateServerSkewFromDateHeader(resp.Header.Get("Date"))
				drainAndClose(resp.Body)
				return nil
			}
			drainAndClose(resp.Body)
		}
		log.Println("Server není dostupný. Zkouším znovu za", backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (t *AuthTransport) currentTokens() (access, refresh string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Tokens == nil {
		return "", ""
	}
	return t.Tokens.AccessToken, t.Tokens.RefreshToken
}

func (t *AuthTransport) refreshLocked(refreshToken string) error {
	if t.AS == nil || t.Tokens == nil {
		return errors.New("auth transport not initialized")
	}

	// Read the latest refresh token under lock
	t.mu.Lock()
	rt := t.Tokens.RefreshToken
	t.mu.Unlock()

	nt, err := t.AS.RefreshTokens(rt)
	if err != nil {
		return err
	}
	// Update tokens under lock and copy callback
	t.mu.Lock()
	t.Tokens.AccessToken = nt.AccessToken
	t.Tokens.RefreshToken = nt.RefreshToken
	cb := t.OnRefresh
	t.mu.Unlock()
	// Invoke callback outside the lock
	if cb != nil {
		cb(nt)
	}
	return nil
}

// recoverLocked calls the /token/recover endpoint with DPoP proof to obtain fresh tokens.
func (t *AuthTransport) RecoverLocked(ctx context.Context) error {
	if t.AS == nil || t.Tokens == nil {
		return errors.New("auth transport not initialized")
	}

	// Construct recover request (POST, empty body) with DPoP only
	recoverURL := t.AS.serverURL + "/token/recover"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, recoverURL, nil)
	if err != nil {
		return err
	}
	// Use shared skew tracking to avoid stale proofs.
	iat := t.AS.currentDPoPIssuedAt()
	if dpop, derr := CreateDPoPAt(http.MethodPost, recoverURL, "", iat); derr == nil {
		req.Header.Set("DPoP", dpop)
	}

	client := &http.Client{Transport: t.Base, Timeout: 30 * time.Second, CheckRedirect: tokenClient.CheckRedirect}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(res.Body)
	if unknownDevice(res) {
		return ErrNotRegistered
	}
	if res.StatusCode != http.StatusOK {
		return errors.New("POST chyba pri obnoveni tokenu pres recover")
	}

	var payload struct {
		Tokens Tokens `json:"tokens"`
	}
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		return err
	}

	// Update tokens and notify callback
	t.mu.Lock()
	t.Tokens.AccessToken = payload.Tokens.AccessToken
	t.Tokens.RefreshToken = payload.Tokens.RefreshToken
	cb := t.OnRefresh
	t.mu.Unlock()
	if cb != nil {
		cb(payload.Tokens)
	}
	return nil
}

func (t *AuthTransport) setAuthHeaders(req *http.Request, accessToken string) {
	if accessToken == "" {
		return
	}
	req.Header.Set("X-Client-Version", consts.Version)

	// Check if installed via MSI
	platform := "windows-exe"
	if val, err := registry.GetRegisteryValue(winreg.LOCAL_MACHINE, consts.RegisteryRootKey, "installed_via_msi"); err == nil {
		if val != "" {
			platform = "windows-msi"
		}
	}
	req.Header.Set("X-Client-Platform", platform)

	req.Header.Set("Authorization", "Bearer "+accessToken)
	// Adjust iat by observed server skew shared with direct auth flows.
	iat := t.AS.currentDPoPIssuedAt()
	if dpop, err := CreateDPoPAt(req.Method, req.URL.String(), accessToken, iat); err == nil {
		req.Header.Set("DPoP", dpop)
	} else {
		log.Println("DPoP build error:", err)
	}
}

func cloneRequest(req *http.Request) *http.Request {
	// Clone preserves most fields; Header must be deep-copied
	r2 := req.Clone(req.Context())
	r2.Header = make(http.Header, len(req.Header))
	for k, vv := range req.Header {
		cp := make([]string, len(vv))
		copy(cp, vv)
		r2.Header[k] = cp
	}
	return r2
}

func drainAndClose(rc io.ReadCloser) {
	if rc == nil {
		return
	}
	io.Copy(io.Discard, rc)
	rc.Close()
}

// isBypassedPath returns true for endpoints that should not be wrapped
// by the auth middleware (no auto-refresh, no header injection).
func isBypassedPath(path string) bool {
	switch path {
	case "/health", "/enroll", "/token/refresh", "/token/recover":
		return true
	default:
		// Also bypass client download paths to avoid recursion during updates
		if strings.HasPrefix(path, "/client/download/") {
			return true
		}
		return false
	}
}

// checkForUpdate checks the response for update headers and triggers update if available
func (t *AuthTransport) checkForUpdate(resp *http.Response) {
	u := updater.GetUpdater()
	if u == nil {
		return
	}
	u.ProcessUpdate(resp)
}
