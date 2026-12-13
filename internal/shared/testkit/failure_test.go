package testkit

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFailedStackRetainsLogsAndTeardownFailure(t *testing.T) {
	secrets := []string{"pg-password", "valkey-password", "app-password"}
	order := []string{}
	message := failedStack(context.Background(), errors.New("startup pg-password"), secrets, []string{"tenant-private"},
		func(_ context.Context, service string) (io.ReadCloser, error) {
			order = append(order, "logs:"+service)
			return io.NopCloser(strings.NewReader(service + " valkey-password app-password tenant-private diagnostic\n" + strings.Repeat("x", 16000))), nil
		}, func(context.Context) error {
			order = append(order, "down")
			return errors.New("compose down failed: app-password; Docker leftovers possible")
		})
	text := message.Error()
	for _, fragment := range []string{"startup", "postgres", "valkey", "diagnostic", "compose down failed", "Docker leftovers possible", "[REDACTED]"} {
		if !strings.Contains(text, fragment) {
			t.Errorf("failure omitted %q: %s", fragment, text)
		}
	}
	for _, secret := range append(secrets, "tenant-private") {
		if strings.Contains(text, secret) {
			t.Errorf("failure leaked private value %q", secret)
		}
	}
	if len(text) > 17000 {
		t.Errorf("diagnostics unbounded: %d bytes", len(text))
	}
	if got := strings.Join(order, ","); got != "logs:postgres,logs:valkey,down" {
		t.Errorf("diagnostics were not captured before cleanup: %s", got)
	}
}
