package updater

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	attemptFile   = "attempt.json"
	minRetryDelay = 15 * time.Minute
	maxRetryDelay = 24 * time.Hour
)

// attempt records the last try to install an update. It is saved before the
// installation starts, because a failed one can restart the service, which
// would otherwise try again immediately.
type attempt struct {
	ID        string
	Version   string
	Hash      string    `json:"hash"`
	Count     int       `json:"count"`
	NotBefore time.Time `json:"not_before"`
}

// allows reports whether the update may be tried now. A different package is
// always allowed, so uploading a fixed one does not have to wait.
func (a attempt) allows(info *UpdateInfo, now time.Time) bool {
	if !strings.EqualFold(a.Hash, info.Hash) {
		return true
	}
	// A time further away than any delay comes from a wrong clock.
	return !now.Before(a.NotBefore) || a.NotBefore.Sub(now) > maxRetryDelay
}

// next returns the attempt that starts now. The delay doubles with every try
// of the same package.
func (a attempt) next(info *UpdateInfo, now time.Time) attempt {
	count := 1
	if strings.EqualFold(a.Hash, info.Hash) {
		count = a.Count + 1
	}
	delay := minRetryDelay
	for i := 1; i < count && delay < maxRetryDelay; i++ {
		delay *= 2
	}
	return attempt{ID: info.ID, Version: info.Version, Hash: info.Hash, Count: count, NotBefore: now.Add(min(delay, maxRetryDelay))}
}

func (a attempt) save(dir string) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, attemptFile), data, 0600)
}

// loadAttempt returns an empty attempt if there is no readable one.
func loadAttempt(dir string) attempt {
	var a attempt
	data, err := os.ReadFile(filepath.Join(dir, attemptFile))
	if err != nil || json.Unmarshal(data, &a) != nil {
		return attempt{}
	}
	return a
}
