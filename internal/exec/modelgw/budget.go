package modelgw

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// Budget is the per-tenant spend counter. Implementations must keep every
// tenant's counter disjoint.
//
// Why not internal/shared/ratelimit: its Counter contract is
// IncrWindow (INCR by one inside a fixed window, keyed rl/{tenant}/{dim}),
// i.e. a request-rate limiter. The model budget is a cumulative micro-dollar
// debit of variable size (reserve, then settle to metered cost, or release on
// provider failure) under the spec key modelgw:{tenant_id}:micros, which needs
// INCRBY/DECRBY that the shared counter does not expose. internal/shared/metering
// is not a fit either: it emits priced-free usage events to the outbox and
// explicitly rejects cost fields.
type Budget interface {
	// Reserve atomically adds micros to the tenant's spend and returns the new
	// total, or ErrBudgetExceeded (leaving spend unchanged) if the total would
	// exceed limit. Any store failure is ErrBudgetUnavailable.
	Reserve(ctx context.Context, tenantID string, micros, limit int64) (int64, error)
	// Adjust adds delta (which may be negative) to the tenant's spend.
	Adjust(ctx context.Context, tenantID string, delta int64) error
	// Spent returns the tenant's current spend.
	Spent(ctx context.Context, tenantID string) (int64, error)
}

var canonicalTenant = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// BudgetKey is the Valkey key of a tenant's spend counter:
// <namespace>modelgw:<tenant_id>:micros. namespace is empty in production and
// isolates test runs sharing one Valkey.
func BudgetKey(namespace, tenantID string) string {
	return namespace + "modelgw:" + tenantID + ":micros"
}

// BudgetRevisionKey is the Valkey key of the ledger revision of the spend cached at BudgetKey:
// <namespace>modelgw:<tenant_id>:rev.
func BudgetRevisionKey(namespace, tenantID string) string {
	return namespace + "modelgw:" + tenantID + ":rev"
}

// ValkeyBudget is the model spend cache on the shared Valkey client. control-api composes LedgerBudget
// (spend_ledger.go), for which Postgres model_spend_ledger is the source of truth and this type is the write-through
// cache (storeBalance, cachedSpent). Used on its own as a Budget (tests and local tools) it is a Valkey-only counter
// with no expiry that is lost with Valkey.
type ValkeyBudget struct {
	client    *valkey.Client
	namespace string
}

// NewValkeyBudget builds a budget on a plain-TCP client (tests and local
// tools). password may be empty only for a local fixture that disables AUTH.
// Binaries use NewValkeyBudgetWithClient.
func NewValkeyBudget(addr, password, namespace string) (*ValkeyBudget, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("modelgw: valkey address required")
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		return nil, errors.New("modelgw: valkey address required")
	}
	return NewValkeyBudgetWithClient(client, namespace)
}

// NewValkeyBudgetWithClient requires a client (AUTH optional, as for NewValkeyBudget).
func NewValkeyBudgetWithClient(client *valkey.Client, namespace string) (*ValkeyBudget, error) {
	if client == nil {
		return nil, errors.New("modelgw: valkey client required")
	}
	return &ValkeyBudget{client: client, namespace: namespace}, nil
}

func (b *ValkeyBudget) key(tenantID string) (string, error) {
	if !canonicalTenant.MatchString(tenantID) {
		return "", ErrNotFound
	}
	return BudgetKey(b.namespace, tenantID), nil
}

// Reserve uses INCRBY then, on overshoot, DECRBY to roll back. Concurrent
// reservations can transiently observe each other's rollback and be refused;
// that errs toward refusing, never toward overspending.
func (b *ValkeyBudget) Reserve(ctx context.Context, tenantID string, micros, limit int64) (int64, error) {
	key, err := b.key(tenantID)
	if err != nil {
		return 0, err
	}
	if micros <= 0 {
		return 0, fmt.Errorf("%w: reservation must be positive", ErrInvalidRequest)
	}
	total, err := b.int(ctx, false, "INCRBY", key, strconv.FormatInt(micros, 10))
	if err != nil {
		return 0, err
	}
	if total > limit {
		if _, err := b.int(ctx, false, "DECRBY", key, strconv.FormatInt(micros, 10)); err != nil {
			return 0, err
		}
		return total - micros, ErrBudgetExceeded
	}
	return total, nil
}

// Adjust applies a signed delta with INCRBY.
func (b *ValkeyBudget) Adjust(ctx context.Context, tenantID string, delta int64) error {
	key, err := b.key(tenantID)
	if err != nil {
		return err
	}
	if delta == 0 {
		return nil
	}
	_, err = b.int(ctx, false, "INCRBY", key, strconv.FormatInt(delta, 10))
	return err
}

// Spent reads the tenant's counter; a missing key is zero.
func (b *ValkeyBudget) Spent(ctx context.Context, tenantID string) (int64, error) {
	key, err := b.key(tenantID)
	if err != nil {
		return 0, err
	}
	raw, err := b.get(ctx, key)
	if err != nil {
		return 0, err
	}
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, ErrBudgetUnavailable
	}
	return value, nil
}

// storeBalanceScript caches a committed balance only when its revision is newer than the cached one, so a late
// write-through from another replica never replaces a newer balance. KEYS: spend, revision; ARGV: micros, revision.
const storeBalanceScript = `local cur = redis.call('GET', KEYS[2])
if cur and tonumber(cur) >= tonumber(ARGV[2]) then return 0 end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[2], ARGV[2])
return 1`

// cachedSpendScript reads the cached spend, and nothing when no revision is cached: a value without a revision
// (a counter from before) is not a ledger balance.
const cachedSpendScript = `if redis.call('EXISTS', KEYS[2]) == 0 then return false end
return redis.call('GET', KEYS[1])`

// storeBalance writes a committed ledger balance through to the cache. It is a compare-and-set on the
// revision, so it is idempotent and a retry after a lost reply is harmless. It reports whether the cache changed.
func (b *ValkeyBudget) storeBalance(ctx context.Context, tenantID string, balance Balance) (bool, error) {
	key, err := b.key(tenantID)
	if err != nil {
		return false, err
	}
	if balance.Revision <= 0 {
		return false, fmt.Errorf("%w: revision must be positive", ErrInvalidRequest)
	}
	stored, err := b.int(ctx, true, "EVAL", storeBalanceScript, "2", key, BudgetRevisionKey(b.namespace, tenantID),
		strconv.FormatInt(balance.Micros, 10), strconv.FormatInt(balance.Revision, 10))
	if err != nil {
		return false, err
	}
	return stored == 1, nil
}

// cachedSpent reads the cached spend; ok is false on a miss (a cold or lost cache, or no cached revision).
func (b *ValkeyBudget) cachedSpent(ctx context.Context, tenantID string) (int64, bool, error) {
	key, err := b.key(tenantID)
	if err != nil {
		return 0, false, err
	}
	raw, isNil, err := b.call(ctx, true, "EVAL", cachedSpendScript, "2", key, BudgetRevisionKey(b.namespace, tenantID))
	if err != nil {
		return 0, false, err
	}
	if isNil {
		return 0, false, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false, ErrBudgetUnavailable
	}
	return value, true, nil
}

func (b *ValkeyBudget) get(ctx context.Context, key string) (string, error) {
	value, isNil, err := b.call(ctx, true, "GET", key)
	if err != nil {
		return "", err
	}
	if isNil {
		return "", nil
	}
	return value, nil
}

func (b *ValkeyBudget) int(ctx context.Context, idempotent bool, args ...string) (int64, error) {
	raw, _, err := b.call(ctx, idempotent, args...)
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, ErrBudgetUnavailable
	}
	return value, nil
}

// call makes up to two attempts on the shared client. A failure before the command is written
// (dial, AUTH) is always retried: nothing reached Valkey. A failure after the
// write is retried only for idempotent reads, because retrying INCRBY after a
// lost reply could debit twice.
func (b *ValkeyBudget) call(ctx context.Context, idempotent bool, args ...string) (string, bool, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		value, isNil, sent, err := b.callOnce(ctx, args)
		if err == nil {
			return value, isNil, nil
		}
		last = err
		if ctx.Err() != nil || (sent && !idempotent) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if last == nil {
		last = ErrBudgetUnavailable
	}
	return "", false, last
}

// callOnce reports sent=true once the command bytes may have reached Valkey.
func (b *ValkeyBudget) callOnce(ctx context.Context, args []string) (value string, isNil bool, sent bool, err error) {
	reply, err := b.client.Do(ctx, args...)
	if err != nil {
		return "", false, !errors.Is(err, valkey.ErrNotSent), ErrBudgetUnavailable
	}
	switch reply.Kind {
	case valkey.KindSimple, valkey.KindInt:
		return reply.Str, false, true, nil
	case valkey.KindBulk:
		if reply.Null {
			return "", true, true, nil
		}
		if len(reply.Str) > 1<<20 {
			return "", false, true, ErrBudgetUnavailable
		}
		return reply.Str, false, true, nil
	}
	// '-' error replies (WRONGTYPE, overflow) arrive as errors above; anything else is unavailable.
	return "", false, true, ErrBudgetUnavailable
}
