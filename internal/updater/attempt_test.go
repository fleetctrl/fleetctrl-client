package updater

import (
	"testing"
	"time"
)

func TestAttemptDelays(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	info := &UpdateInfo{Hash: "AB"}
	var last attempt
	for i, want := range []time.Duration{
		15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour,
	} {
		if !last.allows(info, now) {
			t.Fatalf("attempt %d is not allowed at %v", i+1, now)
		}
		last = last.next(info, now)
		if got := last.NotBefore.Sub(now); got != want {
			t.Fatalf("attempt %d: next one after %v, want %v", i+1, got, want)
		}
		if last.allows(info, now.Add(want-time.Second)) {
			t.Fatalf("attempt %d can be repeated too early", i+1)
		}
		now = now.Add(want)
	}

	if last = last.next(info, now); !last.allows(&UpdateInfo{Hash: "cd"}, now) {
		t.Fatal("another package has to wait")
	}
	if last.allows(&UpdateInfo{Hash: "ab"}, now) {
		t.Fatal("the hash comparison is case-sensitive")
	}
	if !last.allows(info, now.AddDate(-1, 0, 0)) {
		t.Fatal("a corrected clock blocks updates")
	}
	if got := last.next(&UpdateInfo{Hash: "cd"}, now); got.Count != 1 {
		t.Fatalf("another package starts with attempt %d", got.Count)
	}
}
