package secrets

import (
	"context"
	"errors"
	"testing"
)

// TestLocalStubErrorClasses (V9): the local stub answers the sentinels, with the texts it always had: an
// absent or empty value is ErrNotFound, a nil stub ErrUnavailable; a value is returned as a copy.
func TestLocalStubErrorClasses(t *testing.T) {
	stub := NewLocalStub(map[string][]byte{"present": []byte("value-0123456789abcdef"), "empty": nil})
	ctx := context.Background()
	for _, name := range []string{"absent", "empty"} {
		if _, err := stub.Get(ctx, name); !errors.Is(err, ErrNotFound) || err.Error() != "secret not found" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var none *LocalStub
	if _, err := none.Get(ctx, "present"); !errors.Is(err, ErrUnavailable) || err.Error() != "secret provider unavailable" {
		t.Fatalf("nil stub: %v", err)
	}
	got, err := stub.Get(ctx, "present")
	if err != nil || string(got) != "value-0123456789abcdef" {
		t.Fatalf("present: %q, %v", got, err)
	}
	got[0] = 'X'
	if again, _ := stub.Get(ctx, "present"); string(again) != "value-0123456789abcdef" {
		t.Fatal("the caller's copy changed the stub")
	}
	if errors.Is(ErrDenied, ErrNotFound) || errors.Is(ErrDenied, ErrUnavailable) || errors.Is(ErrNotFound, ErrUnavailable) {
		t.Fatal("the sentinels are not distinct")
	}
}
