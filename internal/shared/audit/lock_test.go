package audit

import (
	"context"
	"testing"
)

type nopObserver struct{}

func (nopObserver) Waiting()       {}
func (nopObserver) Acquired(error) {}

// TestLockObserverContext: a context carries the observer it was given; a nil observer leaves the
// context unchanged, and a context without one gives nil (AppendTx then observes nothing).
func TestLockObserverContext(t *testing.T) {
	ctx := context.Background()
	if LockObserverFrom(ctx) != nil {
		t.Fatal("a bare context carries an observer")
	}
	if got := WithLockObserver(ctx, nil); got != ctx {
		t.Fatal("a nil observer changed the context")
	}
	var o LockObserver = nopObserver{}
	if got := LockObserverFrom(WithLockObserver(ctx, o)); got != o {
		t.Fatalf("observer = %v, want the one given", got)
	}
}
