package testkit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go/modules/compose"
)

// TenantFixture identifies a test-only tenant; no production migration is installed.
type TenantFixture struct{ ID string }

type TestDB struct {
	Tenants          [2]TenantFixture
	MigrationVersion int
	StartupDuration  time.Duration
	AppRole          string
	ValkeyNamespace  string
	app              *sql.DB
	stack            *compose.DockerCompose
	valkeyAddr       string
	valkeyPassword   string
	secrets          []string
}

var tenantUUID = regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`)

func privateDiagnostic(message string, secrets, tenantIDs []string) string {
	for _, private := range append(append([]string{}, secrets...), tenantIDs...) {
		if private != "" {
			message = strings.ReplaceAll(message, private, "[REDACTED]")
		}
	}
	message = tenantUUID.ReplaceAllString(message, "[REDACTED]")
	if len(message) > 2048 {
		message = message[:2048] + " [truncated]"
	}
	return message
}

// failedStack keeps diagnostics before Down removes containers; callbacks allow a
// failure-path test without launching Docker.
func failedStack(ctx context.Context, cause error, secrets, tenantIDs []string,
	logs func(context.Context, string) (io.ReadCloser, error), cleanup func(context.Context) error) error {
	parts := []error{errors.New(privateDiagnostic(cause.Error(), secrets, tenantIDs))}
	for _, service := range []string{"postgres", "valkey"} {
		logCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		reader, err := logs(logCtx, service)
		if err != nil {
			parts = append(parts, fmt.Errorf("%s logs unavailable: %s", service, privateDiagnostic(err.Error(), secrets, tenantIDs)))
		} else {
			data, readErr := io.ReadAll(io.LimitReader(reader, 8193))
			_ = reader.Close()
			if readErr != nil {
				parts = append(parts, fmt.Errorf("%s logs unreadable: %s", service, privateDiagnostic(readErr.Error(), secrets, tenantIDs)))
			}
			if len(data) > 8192 {
				data = data[:8192]
				if end := bytes.LastIndexByte(data, '\n'); end >= 0 {
					data = data[:end+1]
				} else {
					data = nil
				}
			}
			parts = append(parts, fmt.Errorf("%s logs: %s", service, privateDiagnostic(string(data), secrets, tenantIDs)))
		}
		cancel()
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cleanup(cleanupCtx); err != nil {
		parts = append(parts, errors.New(privateDiagnostic(err.Error(), secrets, tenantIDs)))
	}
	return errors.Join(parts...)
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func uuidV7() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	millis := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		buf[i] = byte(millis)
		millis >>= 8
	}
	buf[6] = (buf[6] & 0x0f) | 0x70
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[:4], buf[4:6], buf[6:8], buf[8:10], buf[10:]), nil
}

func dsn(host, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: host, Path: "/testkit"}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

// NewTestDB owns both services via the Compose module and applies only test schema v1.
func NewTestDB(ctx context.Context, composeFile string) (result *TestDB, err error) {
	pgSecret, err := randomHex(24)
	if err != nil {
		return nil, errors.New("testkit credential generation failed")
	}
	valkeySecret, err := randomHex(24)
	if err != nil {
		return nil, errors.New("testkit credential generation failed")
	}
	appSecret, err := randomHex(24)
	if err != nil {
		return nil, errors.New("testkit credential generation failed")
	}
	namespace, err := randomHex(16)
	if err != nil {
		return nil, errors.New("testkit namespace generation failed")
	}
	stack, err := compose.NewDockerComposeWith(compose.WithStackFiles(composeFile), compose.StackIdentifier("testkit-"+namespace))
	if err != nil {
		return nil, fmt.Errorf("testkit compose initialization failed: %w", err)
	}
	result = &TestDB{stack: stack, AppRole: "testkit_app", ValkeyNamespace: "testkit:" + namespace + ":", secrets: []string{pgSecret, valkeySecret, appSecret}}
	defer func() {
		if err != nil {
			tenantIDs := []string{result.Tenants[0].ID, result.Tenants[1].ID}
			err = failedStack(context.Background(), err, result.secrets, tenantIDs, func(ctx context.Context, service string) (io.ReadCloser, error) {
				container, lookupErr := stack.ServiceContainer(ctx, service)
				if lookupErr != nil {
					return nil, lookupErr
				}
				return container.Logs(ctx)
			}, result.Close)
			result = nil
		}
	}()
	stack.WithEnv(map[string]string{"TESTKIT_PG_PASSWORD": pgSecret, "TESTKIT_VALKEY_PASSWORD": valkeySecret})
	start := time.Now()
	startupCtx, cancelStartup := context.WithTimeout(ctx, 85*time.Second)
	defer cancelStartup()
	ctx = startupCtx
	if err = stack.Up(ctx, compose.Wait(true)); err != nil {
		return result, fmt.Errorf("testkit compose startup failed: %s", privateDiagnostic(err.Error(), result.secrets, nil))
	}
	pg, err := stack.ServiceContainer(ctx, "postgres")
	if err != nil {
		return result, errors.New("testkit postgres container lookup failed")
	}
	valkey, err := stack.ServiceContainer(ctx, "valkey")
	if err != nil {
		return result, errors.New("testkit valkey container lookup failed")
	}
	pgHost, err := pg.Host(ctx)
	if err != nil {
		return result, errors.New("testkit postgres host lookup failed")
	}
	pgPort, err := pg.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return result, errors.New("testkit postgres port lookup failed")
	}
	valkeyHost, err := valkey.Host(ctx)
	if err != nil {
		return result, errors.New("testkit valkey host lookup failed")
	}
	valkeyPort, err := valkey.MappedPort(ctx, "6379/tcp")
	if err != nil {
		return result, errors.New("testkit valkey port lookup failed")
	}
	// Compose binds IPv4 loopback; localhost can otherwise resolve to ::1 first.
	if pgHost == "localhost" {
		pgHost = "127.0.0.1"
	}
	if valkeyHost == "localhost" {
		valkeyHost = "127.0.0.1"
	}
	result.valkeyAddr = net.JoinHostPort(valkeyHost, valkeyPort.Port())
	result.valkeyPassword = valkeySecret
	admin, err := sql.Open("postgres", dsn(net.JoinHostPort(pgHost, pgPort.Port()), "postgres", pgSecret))
	if err != nil {
		return result, errors.New("testkit admin connection failed")
	}
	defer admin.Close()
	readyCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		err = admin.PingContext(readyCtx)
		if err == nil || readyCtx.Err() != nil {
			break
		}
		select {
		case <-readyCtx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil {
		return result, fmt.Errorf("testkit postgres readiness failed at %s: %s", net.JoinHostPort(pgHost, pgPort.Port()), privateDiagnostic(err.Error(), result.secrets, nil))
	}
	// Only ephemeral rows belong here; canonical control migrations have a separate owner.
	for _, statement := range []string{
		"CREATE TABLE testkit_rows (tenant_id uuid NOT NULL, value text NOT NULL)",
		"ALTER TABLE testkit_rows ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE testkit_rows FORCE ROW LEVEL SECURITY",
		"CREATE POLICY testkit_tenant ON testkit_rows USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)",
		"CREATE ROLE testkit_app LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD " + pq.QuoteLiteral(appSecret),
		"GRANT CONNECT ON DATABASE testkit TO testkit_app",
		"GRANT USAGE ON SCHEMA public TO testkit_app",
		"GRANT SELECT, INSERT ON testkit_rows TO testkit_app",
	} {
		if _, err = admin.ExecContext(ctx, statement); err != nil {
			return result, errors.New("testkit schema v1 migration failed")
		}
	}
	result.MigrationVersion = 1
	result.app, err = sql.Open("postgres", dsn(net.JoinHostPort(pgHost, pgPort.Port()), result.AppRole, appSecret))
	if err != nil {
		return result, errors.New("testkit application connection failed")
	}
	if err = result.app.PingContext(ctx); err != nil {
		return result, errors.New("testkit application role login failed")
	}
	var super, bypass bool
	if err = result.app.QueryRowContext(ctx, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&super, &bypass); err != nil || super || bypass {
		return result, errors.New("testkit application role must be NOSUPERUSER NOBYPASSRLS")
	}
	for i := range result.Tenants {
		result.Tenants[i].ID, err = uuidV7()
		if err != nil {
			return result, errors.New("testkit tenant generation failed")
		}
	}
	if err = result.PingValkey(ctx); err != nil {
		return result, err
	}
	result.StartupDuration = time.Since(start)
	return result, nil
}

// WithTenant sets LOCAL scope on the app-role connection, never on a pooled session.
func (d *TestDB) WithTenant(ctx context.Context, tenant string, run func(*sql.Tx) error) error {
	tx, err := d.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if tenant != "" {
		if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenant); err != nil {
			return err
		}
	}
	if err := run(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ValkeyKey is unique to this fixture; consumers must never write bare keys.
func (d *TestDB) ValkeyKey(key string) string { return d.ValkeyNamespace + key }

func (d *TestDB) valkeyCall(ctx context.Context, args ...string) (string, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.valkeyAddr)
	if err != nil {
		return "", errors.New("testkit valkey connection failed")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	write := func(parts ...string) error {
		if _, err := fmt.Fprintf(conn, "*%d\r\n", len(parts)); err != nil {
			return err
		}
		for _, part := range parts {
			if _, err := fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(part), part); err != nil {
				return err
			}
		}
		return nil
	}
	if err := write("AUTH", d.valkeyPassword); err != nil {
		return "", errors.New("testkit valkey authentication failed")
	}
	r := bufio.NewReader(conn)
	if line, readErr := r.ReadString('\n'); readErr != nil || line != "+OK\r\n" {
		return "", errors.New("testkit valkey authentication failed")
	}
	if err := write(args...); err != nil {
		return "", errors.New("testkit valkey command failed")
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", errors.New("testkit valkey response failed")
	}
	if strings.HasPrefix(line, "+") {
		return strings.TrimSuffix(strings.TrimPrefix(line, "+"), "\r\n"), nil
	}
	if !strings.HasPrefix(line, "$") {
		return "", errors.New("testkit valkey response denied")
	}
	size, err := strconv.Atoi(strings.TrimSpace(line[1:]))
	if err != nil || size < 0 || size > 1<<20 {
		return "", errors.New("testkit valkey response size invalid")
	}
	buf := make([]byte, size+2)
	if _, err := io.ReadFull(r, buf); err != nil || string(buf[size:]) != "\r\n" {
		return "", errors.New("testkit valkey response truncated")
	}
	return string(buf[:size]), nil
}

func (d *TestDB) PingValkey(ctx context.Context) error {
	response, err := d.valkeyCall(ctx, "PING")
	if err != nil {
		return err
	}
	if response != "PONG" {
		return errors.New("testkit valkey ping failed")
	}
	return nil
}

func (d *TestDB) SetValkey(ctx context.Context, key, value string) error {
	response, err := d.valkeyCall(ctx, "SET", d.ValkeyKey(key), value)
	if err != nil {
		return err
	}
	if response != "OK" {
		return errors.New("testkit valkey set failed")
	}
	return nil
}

func (d *TestDB) GetValkey(ctx context.Context, key string) (string, error) {
	return d.valkeyCall(ctx, "GET", d.ValkeyKey(key))
}

func (d *TestDB) Close(ctx context.Context) error {
	if d.app != nil {
		_ = d.app.Close()
	}
	if d.stack == nil {
		return nil
	}
	var problems []error
	if err := d.stack.Down(ctx, compose.RemoveOrphans(true), compose.RemoveVolumes(true)); err != nil {
		problems = append(problems, fmt.Errorf("compose down failed (Docker leftovers possible): %s", privateDiagnostic(err.Error(), d.secrets, nil)))
	}
	if err := d.stack.Close(); err != nil {
		problems = append(problems, fmt.Errorf("compose client close failed (Docker leftovers possible): %s", privateDiagnostic(err.Error(), d.secrets, nil)))
	}
	return errors.Join(problems...)
}
