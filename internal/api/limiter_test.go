package api

import (
	"testing"
	"time"
)

func TestFailureLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newFailureLimiter(3, time.Minute, func() time.Time { return now })
	key := "login:1.2.3.4"

	for i := 0; i < 2; i++ {
		l.fail(key)
		if l.blocked(key) {
			t.Fatalf("blocked too early after %d failures", i+1)
		}
	}
	l.fail(key)
	if !l.blocked(key) {
		t.Fatal("expected key to be blocked after max failures")
	}

	now = now.Add(2 * time.Minute)
	if l.blocked(key) {
		t.Fatal("block should expire after the window")
	}

	// Successful login resets the counter.
	l.fail(key)
	l.reset(key)
	l.fail(key)
	l.fail(key)
	if l.blocked(key) {
		t.Fatal("reset must clear accumulated failures")
	}
}
