package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"KiskaLE/RustDesk-ID/internal/database"

	"github.com/google/uuid"
)

var ErrInvalidKind = errors.New("unsupported synchronization kind")

type Result struct {
	Status  database.SyncStatus
	Details any
}

type Runner func(context.Context, database.SyncKind) (Result, error)

type Coordinator struct {
	ctx    context.Context
	repo   database.Repository
	runner Runner

	mu     sync.Mutex
	active map[database.SyncKind]activeRun
}

type activeRun struct {
	id   string
	done chan struct{} // closed when the run has ended and its result is stored
}

func NewCoordinator(ctx context.Context, repo database.Repository, runner Runner) *Coordinator {
	return &Coordinator{ctx: ctx, repo: repo, runner: runner, active: make(map[database.SyncKind]activeRun)}
}

func validKind(kind database.SyncKind) bool {
	switch kind {
	case database.SyncDevice, database.SyncAppsStatus, database.SyncAppsReconcile, database.SyncFull:
		return true
	default:
		return false
	}
}

func conflicts(a, b database.SyncKind) bool {
	if a == database.SyncFull || b == database.SyncFull {
		return true
	}
	if a == database.SyncDevice || b == database.SyncDevice {
		return a == b
	}
	return true // status and reconcile share detection/installation resources
}

// Trigger creates a queued run, or returns the existing conflicting run. The
// operation uses the service context and therefore survives UI disconnection.
func (c *Coordinator) Trigger(kind database.SyncKind, trigger database.SyncTrigger) (database.SyncRun, bool, error) {
	run, _, duplicate, err := c.start(kind, trigger)
	return run, duplicate, err
}

// Run waits for a run of kind that started after the call and returns its
// result. A run that is already in progress may have missed the change the
// caller wants to pick up, so Run lets it finish first.
func (c *Coordinator) Run(ctx context.Context, kind database.SyncKind, trigger database.SyncTrigger) (database.SyncRun, error) {
	requested := time.Now().UTC()
	for {
		run, done, duplicate, err := c.start(kind, trigger)
		if err != nil {
			return run, err
		}
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-done:
		}
		if !duplicate || (run.Kind == kind && !run.CreatedAt.Before(requested)) {
			return c.repo.GetSyncRun(ctx, run.ID)
		}
	}
}

func (c *Coordinator) start(kind database.SyncKind, trigger database.SyncTrigger) (database.SyncRun, <-chan struct{}, bool, error) {
	if !validKind(kind) {
		return database.SyncRun{}, nil, false, ErrInvalidKind
	}
	c.mu.Lock()
	for activeKind, active := range c.active {
		if conflicts(kind, activeKind) {
			c.mu.Unlock()
			run, err := c.repo.GetSyncRun(context.Background(), active.id)
			return run, active.done, true, err
		}
	}
	now := time.Now().UTC()
	run := database.SyncRun{
		ID: uuid.NewString(), Kind: kind, Trigger: trigger,
		Status: database.SyncQueued, CreatedAt: now,
	}
	if err := c.repo.BeginSyncRun(context.Background(), run); err != nil {
		c.mu.Unlock()
		return database.SyncRun{}, nil, false, fmt.Errorf("begin sync run: %w", err)
	}
	done := make(chan struct{})
	c.active[kind] = activeRun{id: run.ID, done: done}
	c.mu.Unlock()

	go c.execute(run, done)
	return run, done, false, nil
}

func (c *Coordinator) execute(run database.SyncRun, done chan<- struct{}) {
	defer func() {
		c.mu.Lock()
		delete(c.active, run.Kind)
		c.mu.Unlock()
		close(done)
	}()

	started := time.Now().UTC()
	run.Status = database.SyncRunning
	run.StartedAt = &started
	if err := c.repo.UpdateSyncRun(context.Background(), run); err != nil {
		return
	}

	result, err := c.runner(c.ctx, run.Kind)
	completed := time.Now().UTC()
	run.CompletedAt = &completed
	if result.Details != nil {
		if encoded, marshalErr := json.Marshal(result.Details); marshalErr == nil {
			run.DetailsJSON = string(encoded)
		}
	}
	if err != nil {
		run.ErrorMessage = err.Error()
		if result.Status == database.SyncPartial {
			run.Status = database.SyncPartial
		} else if errors.Is(err, context.Canceled) {
			run.Status = database.SyncInterrupted
		} else {
			run.Status = database.SyncError
		}
	} else if result.Status != "" {
		run.Status = result.Status
	} else {
		run.Status = database.SyncSuccess
	}
	_ = c.repo.UpdateSyncRun(context.Background(), run)
	_ = c.repo.PruneSyncRuns(context.Background())
}

func (c *Coordinator) GetRun(ctx context.Context, id string) (database.SyncRun, error) {
	return c.repo.GetSyncRun(ctx, id)
}

// Wait blocks until the runs that are active now have ended.
func (c *Coordinator) Wait() {
	c.mu.Lock()
	var pending []chan struct{}
	for _, active := range c.active {
		pending = append(pending, active.done)
	}
	c.mu.Unlock()
	for _, done := range pending {
		<-done
	}
}

func (c *Coordinator) IsRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.active) != 0
}
