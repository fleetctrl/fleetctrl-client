package auth

import (
	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
	ErrRecoveryFailed      = errors.New("token recovery failed")
)

type AuthService struct {
	serverURL string
	timeState serverTimeState
}

type Tokens = enrollment.Tokens

func NewAuthService(serverURL string) *AuthService {
	return &AuthService{serverURL: serverURL}
}

var tokenClient = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (as *AuthService) IsEnrolled(deviceID string) (bool, error) {
	if strings.TrimSpace(deviceID) == "" {
		return false, errors.New("missing device ID")
	}
	res, err := tokenClient.Get(as.serverURL + "/devices/" + url.PathEscape(deviceID) + "/is-enrolled")
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode == 404 {
		return false, nil
	}
	if res.StatusCode != 200 {
		return false, errors.New("cannot verify registration")
	}
	return true, nil
}

func (as *AuthService) RefreshTokens(refreshToken string) (Tokens, error) {
	return as.requestTokens("/token/refresh", map[string]string{"refresh_token": refreshToken}, ErrInvalidRefreshToken)
}

func (as *AuthService) RecoverTokens() (Tokens, error) {
	return as.requestTokens("/token/recover", map[string]string{}, ErrRecoveryFailed)
}

func (as *AuthService) requestTokens(path string, data map[string]string, rejected error) (Tokens, error) {
	target := as.serverURL + path
	as.syncServerSkew()
	proof, err := CreateDPoPAt(http.MethodPost, target, "", as.currentDPoPIssuedAt())
	if err != nil {
		return Tokens{}, err
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Tokens{}, err
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return Tokens{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DPoP", proof)
	res, err := tokenClient.Do(req)
	if err != nil {
		return Tokens{}, err
	}
	defer res.Body.Close()
	if res.StatusCode == 401 {
		return Tokens{}, rejected
	}
	var result enrollment.Result
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&result) != nil || result.Tokens.RefreshToken == "" || result.Tokens.AccessToken == "" {
		return Tokens{}, errors.New("token request failed")
	}
	return result.Tokens, nil
}
