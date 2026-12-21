// Package enrollment implements Hub enrollment independently of Windows storage and IPC.
package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type Result struct {
	DeviceID string `json:"device_id"`
	Tokens   Tokens `json:"tokens"`
}

type Challenge struct {
	ID        string `json:"request_id"`
	URI       string `json:"verification_uri"`
	Code      string `json:"user_code"`
	ExpiresAt int64  `json:"expires_at"`
	Interval  int    `json:"interval"`
}

var (
	errUnavailable = errors.New("Hub není dostupný.")
	errInvalid     = errors.New("Hub vrátil neplatnou odpověď.")
	errExpired     = errors.New("Platnost žádosti vypršela. Spusťte registraci znovu.")
	codePattern    = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
)

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.User != nil || strings.ContainsAny(raw, "\\?#\"") || u.RawPath != "" {
		return nil, errors.New("Zadejte platnou adresu Hubu bez přihlašovacích údajů, parametrů a fragmentu.")
	}
	return u, nil
}

// Endpoint accepts the Hub origin or an explicit API base, including a reverse proxy prefix.
func Endpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("Chybí adresa Hubu. Použijte --url.")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := parseURL(raw)
	if err != nil {
		return "", err
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = "/api"
	}
	return u.String(), nil
}

func (c Challenge) validate(endpoint string) error {
	u, err := parseURL(c.URI)
	if err != nil || (strings.HasPrefix(endpoint, "https://") && u.Scheme != "https") ||
		uuid.Validate(c.ID) != nil || len(c.ID) != 36 || u.Path != "/sign-in/enroll/"+c.ID ||
		!codePattern.MatchString(c.Code) || c.Interval < 1 || c.Interval > 600 {
		return errInvalid
	}
	if time.Now().UnixMilli() >= c.ExpiresAt {
		return errExpired
	}
	return nil
}

type API struct {
	URL   string
	Proof func(string) (string, error)
}

// Never forward a key or proof to a redirect target. This client also stays
// independent of the authenticated transport installed after enrollment.
var httpClient = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (a API) post(ctx context.Context, path, key string, data any, output any) (int, error) {
	var body io.Reader
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return 0, errInvalid
		}
		body = bytes.NewReader(raw)
	}
	target := a.URL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, body)
	if err != nil {
		return 0, errInvalid
	}
	proof, err := a.Proof(target)
	if err != nil {
		return 0, errors.New("Nelze podepsat požadavek klíčem zařízení.")
	}
	req.Header.Set("DPoP", proof)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("enrollment-token", key)
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return 0, errUnavailable
	}
	defer res.Body.Close()
	switch status := res.StatusCode; status {
	case http.StatusAccepted:
		return status, nil
	case http.StatusCreated, http.StatusOK:
		if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(output); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				return status, errUnavailable
			}
			return status, errInvalid
		}
		return status, nil
	case http.StatusBadRequest:
		return status, errors.New("Hub odmítl registraci. Zkontrolujte registrační klíč a zda zařízení už není registrované.")
	case http.StatusUnauthorized:
		return status, errors.New("Hub odmítl podpis DPoP. Zkontrolujte adresu a čas počítače.")
	case http.StatusForbidden:
		return status, errors.New("Žádost o registraci byla zamítnuta.")
	case http.StatusGone:
		return status, errExpired
	default:
		if status >= 500 || status == 429 || status == 408 {
			return status, errUnavailable
		}
		return status, fmt.Errorf("Registrace selhala (HTTP %d). Zkontrolujte adresu Hubu.", status)
	}
}

func (a API) Start(ctx context.Context, name string) (Challenge, error) {
	var c Challenge
	status, err := a.post(ctx, "/enroll/requests", "", map[string]string{"name": name}, &c)
	if err != nil {
		return Challenge{}, err
	}
	if status != 201 {
		return Challenge{}, errInvalid
	}
	return c, c.validate(a.URL)
}

func (r Result) valid() bool {
	return strings.TrimSpace(r.DeviceID) != "" && !strings.ContainsAny(r.DeviceID, "/\\?#") && r.Tokens.AccessToken != "" && r.Tokens.RefreshToken != ""
}

func (a API) WithKey(ctx context.Context, name, jkt, key, deviceID string) (Result, error) {
	data := map[string]string{"name": name, "jkt": jkt}
	if deviceID != "" {
		data["device_id"] = deviceID
	}
	var result Result
	status, err := a.post(ctx, "/enroll", key, data, &result)
	if err != nil {
		return Result{}, err
	}
	if status != 201 || !result.valid() || (deviceID != "" && result.DeviceID != deviceID) {
		return Result{}, errInvalid
	}
	return result, nil
}

// Poll returns a nil result while the request is pending.
func (a API) Poll(ctx context.Context, id string) (*Result, error) {
	var response struct {
		Result
		Status string `json:"status"`
	}
	status, err := a.post(ctx, "/enroll/requests/"+id, "", nil, &response)
	if err != nil {
		return nil, err
	}
	if status == 202 {
		return nil, nil
	}
	if status == 200 {
		// The original 201 was lost. Hub never returns the same session twice.
		if response.Status != "completed" || response.DeviceID == "" {
			return nil, errInvalid
		}
		var recovered Result
		status, err = a.post(ctx, "/token/recover", "", nil, &recovered)
		if err != nil {
			return nil, err
		}
		if status != 200 {
			return nil, errInvalid
		}
		response.Tokens = recovered.Tokens
	}
	if !response.valid() {
		return nil, errInvalid
	}
	return &response.Result, nil
}
