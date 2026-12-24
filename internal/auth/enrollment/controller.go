package enrollment

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type State struct {
	Phase     string `json:"phase"`
	ServerURL string `json:"server_url"`
	Name      string `json:"name"`
	Attempt   string `json:"attempt,omitempty"`
	Code      string `json:"user_code,omitempty"`
	URI       string `json:"verification_uri,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Message   string `json:"message,omitempty"`
}

type Config struct {
	ServerURL, Name, DeviceID, PendingKey string
	PendingRequest                        *Challenge
}

type Store interface {
	PrepareKey() (string, error)
	SaveEndpoint(string) error
	SaveRequest(*Challenge) error
	SavePendingKey(string) error
	SaveIdentity(Result) error
	ClearPending() error
}

type Controller struct {
	ctx    context.Context
	store  Store
	proof  func(string) (string, error)
	ready  chan Result
	mu     sync.Mutex
	state  State
	cancel context.CancelFunc
}

// New claims any saved attempt before the IPC listeners can accept new ones.
func New(ctx context.Context, cfg Config, store Store, proof func(string) (string, error)) (*Controller, error) {
	c := &Controller{ctx: ctx, store: store, proof: proof, ready: make(chan Result, 1), state: State{Phase: "idle", Name: cfg.Name}}
	if cfg.ServerURL != "" {
		endpoint, err := Endpoint(cfg.ServerURL)
		if err != nil {
			return nil, err
		}
		c.state.ServerURL = endpoint
	}
	if cfg.DeviceID != "" {
		if c.state.ServerURL == "" {
			return nil, errors.New("U registrovaného zařízení chybí adresa Hubu.")
		}
		c.state.Phase = "enrolled"
		c.ready <- Result{DeviceID: cfg.DeviceID}
	} else if c.state.ServerURL != "" && (cfg.PendingKey != "" || cfg.PendingRequest != nil) {
		c.begin(cfg.PendingKey, cfg.PendingRequest, true)
	}
	return c, nil
}

func (c *Controller) Ready() <-chan Result { return c.ready }

func (c *Controller) Status() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Active reports whether an enrollment attempt is in progress.
func (c *Controller) Active() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cancel != nil
}

// Reject records that Hub does not know the saved identity, which allows a new
// enrollment. It must not hide an enrollment that completed in the meantime.
func (c *Controller) Reject() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Phase == "enrolled" && len(c.ready) == 0 {
		c.state = State{Phase: "unregistered", Name: c.state.Name, ServerURL: c.state.ServerURL}
	}
}

// Restore records that the Hub at endpoint accepted the saved identity. It
// reports false if an enrollment has taken over since.
func (c *Controller) Restore(endpoint string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil || c.state.ServerURL != endpoint {
		return false
	}
	select {
	case <-c.ready: // the restored session is newer
	default:
	}
	c.state = State{Phase: "enrolled", Name: c.state.Name, ServerURL: endpoint}
	return true
}

func (c *Controller) Start(rawURL, key string) (State, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		return State{}, errors.New("Registrace již probíhá.")
	}
	if c.state.Phase == "enrolled" {
		return State{}, errors.New("Počítač je již registrovaný.")
	}
	if rawURL == "" {
		rawURL = c.state.ServerURL
	}
	endpoint, err := Endpoint(rawURL)
	if err != nil {
		return State{}, err
	}
	key = strings.TrimSpace(key)
	if strings.ContainsAny(key, "\r\n") || len(key) > 4096 {
		return State{}, errors.New("Neplatný registrační klíč.")
	}
	// Never send a previous unattended key to a newly selected Hub.
	if err := c.store.ClearPending(); err != nil {
		return State{}, errors.New("Nelze odstranit předchozí žádost.")
	}
	if err := c.store.SaveEndpoint(endpoint); err != nil {
		return State{}, errors.New("Nelze uložit adresu Hubu.")
	}
	c.state.ServerURL = endpoint
	if key != "" {
		if err := c.store.SavePendingKey(key); err != nil {
			return State{}, errors.New("Nelze uložit registrační klíč.")
		}
	}
	c.begin(key, nil, false)
	return c.state, nil
}

func (c *Controller) begin(key string, saved *Challenge, automatic bool) {
	ctx, cancel := context.WithCancel(c.ctx)
	c.cancel = cancel
	c.state = State{Phase: "starting", Attempt: uuid.NewString(), Name: c.state.Name, ServerURL: c.state.ServerURL}
	go c.run(ctx, c.state, key, saved, automatic)
}

func (c *Controller) Cancel(attempt string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel == nil || attempt != c.state.Attempt || c.state.Phase == "saving" {
		return errors.New("Žádost již není aktivní.")
	}
	c.cancel()
	return nil
}

func (c *Controller) run(ctx context.Context, state State, key string, saved *Challenge, automatic bool) {
	result, err := c.register(ctx, state, key, saved, automatic)
	if err == nil {
		// Once Hub has committed, finish saving even if cancellation raced the 201.
		state.Phase = "saving"
		c.setState(state)
		for c.store.SaveIdentity(result) != nil {
			state.Message = "Nelze uložit registraci. Služba zápis zopakuje."
			c.setState(state)
			select {
			case <-c.ctx.Done():
				return // The next service start can resume or recover.
			case <-time.After(5 * time.Second):
			}
		}
		state.Phase = "enrolled"
		state.Message = ""
	} else if c.ctx.Err() != nil {
		return // Keep pending work for the next service start.
	} else if ctx.Err() != nil {
		state.Phase = "cancelled"
		state.Message = "Registrace byla zrušena."
	} else {
		state.Phase = "failed"
		state.Message = err.Error()
	}
	if c.store.ClearPending() != nil {
		state.Message += " Uloženou žádost nelze odstranit."
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancel()
	c.cancel = nil
	c.state = state
	if err == nil {
		c.ready <- result
	}
}

func (c *Controller) setState(state State) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = state
}

func (c *Controller) register(ctx context.Context, state State, key string, saved *Challenge, automatic bool) (Result, error) {
	jkt, err := c.store.PrepareKey()
	if err != nil {
		return Result{}, errors.New("Nelze načíst nebo vytvořit klíč zařízení.")
	}
	api := API{URL: state.ServerURL, Proof: c.proof}
	if key != "" {
		for delay := 5 * time.Second; ; delay = min(delay*2, 15*time.Minute) {
			result, err := api.WithKey(ctx, state.Name, jkt, key, "")
			if !automatic || !errors.Is(err, errUnavailable) {
				return result, err
			}
			state.Message = "Hub není dostupný. Služba připojení zopakuje."
			c.setState(state)
			select {
			case <-ctx.Done():
				return Result{}, ctx.Err()
			case <-time.After(delay):
			}
		}
	}
	var request Challenge
	if saved != nil {
		request = *saved
		if err := request.validate(api.URL); err != nil {
			return Result{}, err
		}
	} else {
		request, err = api.Start(ctx, state.Name)
		if err != nil {
			return Result{}, err
		}
		if err := c.store.SaveRequest(&request); err != nil {
			return Result{}, errors.New("Nelze uložit žádost o registraci.")
		}
	}
	state.Phase = "pending"
	state.Code, state.URI, state.ExpiresAt = request.Code, request.URI, request.ExpiresAt
	c.setState(state)

	deadline := time.UnixMilli(request.ExpiresAt)
	if limit := time.Now().Add(10 * time.Minute); deadline.After(limit) {
		deadline = limit
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	interval := time.Duration(request.Interval) * time.Second
	delay := interval
	for {
		select {
		case <-ctx.Done():
			return Result{}, errExpired
		case <-time.After(delay):
		}
		result, err := api.Poll(ctx, request.ID)
		if errors.Is(err, errUnavailable) {
			delay = max(interval, min(2*delay, time.Minute))
			continue
		}
		if err != nil {
			return Result{}, err
		}
		if result != nil {
			return *result, nil
		}
		delay = interval
	}
}
