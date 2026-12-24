package auth

import (
	"KiskaLE/RustDesk-ID/internal/auth/enrollment"
	consts "KiskaLE/RustDesk-ID/internal/const"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
	ErrRecoveryFailed      = errors.New("token recovery failed")
	// ErrNotRegistered means that Hub does not know the key of this device.
	ErrNotRegistered = errors.New("device is not registered")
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

// RestoreSession opens a session for the identity saved on this computer. It
// returns ErrNotRegistered only if Hub answered that it does not know the device.
func (as *AuthService) RestoreSession() (Tokens, error) {
	if saved, err := LoadRefreshToken(consts.ProgramDataDir+"/tokens", "refresh_token.txt"); err == nil && saved != "" {
		if tokens, err := as.RefreshTokens(saved); err == nil {
			return tokens, nil
		}
	}
	return as.RecoverTokens()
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
	if res.StatusCode == http.StatusUnauthorized {
		if unknownDevice(res) {
			return Tokens{}, ErrNotRegistered
		}
		return Tokens{}, rejected
	}
	var result enrollment.Result
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&result) != nil || result.Tokens.RefreshToken == "" || result.Tokens.AccessToken == "" {
		return Tokens{}, errors.New("token request failed")
	}
	return result.Tokens, nil
}

// unknownDevice tells a missing registration apart from the other reasons for a
// 401, such as a wrong clock. The message is part of the Hub device API.
func unknownDevice(res *http.Response) bool {
	var body struct {
		Error string `json:"error"`
	}
	return res.StatusCode == http.StatusUnauthorized &&
		json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body) == nil &&
		strings.Contains(body.Error, "Unknown device jkt")
}
