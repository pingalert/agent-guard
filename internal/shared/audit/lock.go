package audit

import "context"

// LockObserver hears about the tenant hash-chain lock one AppendTx takes. Waiting is
// called right before the lock is requested and Acquired right after the request returned. A nil
// err means the lock is now held until the transaction commits or rolls back; a non-nil err means
// it was not taken (lock timeout, deadlock, cancellation) and AppendTx fails with that error. An
// observer only measures: it must not block, panic or use the transaction. An observer may test
// err for nil only: it must not log, label or export err's text. AppendTx without an observer
// behaves exactly as before.
type LockObserver interface {
	Waiting()
	Acquired(err error)
}

type lockObserverKey struct{}

// WithLockObserver returns ctx carrying o for every AppendTx under it. A nil o returns ctx
// unchanged.
func WithLockObserver(ctx context.Context, o LockObserver) context.Context {
	if o == nil {
		return ctx
	}
	return context.WithValue(ctx, lockObserverKey{}, o)
}

// LockObserverFrom returns the observer ctx carries, or nil.
func LockObserverFrom(ctx context.Context) LockObserver {
	o, _ := ctx.Value(lockObserverKey{}).(LockObserver)
	return o
}
