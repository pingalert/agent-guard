// Command local-svid mints short-lived agent JWT-SVIDs for the local demo (ruling
//). It signs with the local issuer's private key file; a Tool Gateway started with
// TOOLGW_ENVIRONMENT=local and TOOLGW_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE (the public half)
// accepts the tokens, and no gateway in any other environment can be configured to. The
// token is built by internal/shared/wim (NewLocalIssuer), the package the gateway verifies
// with, so the two cannot drift:
//
//	sub spiffe://<trust domain>/tenant/<tenant id>/agent/<agent id>[/version/<agent version id>]
//	aud <audience>     iss <issuer>        exp - iat = ttl (at most 900 s)        alg ES256
//
// With --agent-version-id the token is the SVID of that version of the agent: a Tool
// Gateway then takes the call's agent version from it, never from the agent_version_id label.
// The command does not look the version up; whoever holds the key vouches for it.
//
// A token has exactly one audience, and a verifier accepts only its own: a tool-gw token is
// refused by control-api and a control-api token by the Tool Gateway. An agent that calls
// both needs one token per audience (run the command once per audience, each with its own
// --out file). control-api accepts the control-api audience only when it is started with
// CONTROL_API_ENVIRONMENT=local and CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE.
//
// It refuses to start unless LOCAL_SVID_ENVIRONMENT is exactly "local".
//
// Settings (a flag wins over its environment variable):
//
//	--key-file      LOCAL_SVID_KEY_FILE      private key: one SEC1 "EC PRIVATE KEY" or PKCS#8
//	                                         "PRIVATE KEY" PEM block, ECDSA P-256 (required)
//	--trust-domain  LOCAL_SVID_TRUST_DOMAIN  SPIFFE trust domain, the gateway's
//	                                         TOOLGW_SPIFFE_TRUST_DOMAIN (required)
//	--issuer        LOCAL_SVID_ISSUER        iss claim, the gateway's TOOLGW_SPIFFE_JWT_ISSUER
//	                                         (required)
//	--tenant-id     LOCAL_SVID_TENANT_ID     tenant id, UUIDv7 (required)
//	--agent-id      LOCAL_SVID_AGENT_ID      agent id, UUIDv7 (required)
//	--agent-version-id LOCAL_SVID_AGENT_VERSION_ID
//	                                         agent version id, UUIDv7 (optional): the
//	                                         SVID then proves that version of the agent
//	--audience      LOCAL_SVID_AUDIENCE      the one aud claim: tool-gw (default) or
//	                                         control-api; any other value is exit status 2
//	--ttl-seconds   LOCAL_SVID_TTL_SECONDS   token lifetime in seconds, 1..900 (default 600)
//	--out           LOCAL_SVID_TOKEN_FILE    token file path (required unless --once --stdout)
//	--once                                   write one token and exit
//	--stdout                                 with --once only: print the token on standard
//	                                         output (for a host-side driver)
//
// Without --once it loops: it writes the token file, then rewrites it every 2/3 of the ttl
// (a reader always finds a token with at least a third of its lifetime left), until it is
// interrupted. Every write is atomic (a temporary file in the same directory, synced, then
// renamed over the target) and the file has mode 0600 and holds the token only, with no
// trailing newline. A failed refresh is logged and retried after five seconds.
//
// A private key file whose mode is open to group or others (mode & 077) is reported with
// one WARN line and used all the same.
//
// Nothing it logs holds the token or the key. The token appears on standard output only
// with --once --stdout. Exit status: 0 on success or interrupt, 1 on a runtime failure, 2 on
// a usage or configuration error.
package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	envEnvironment = "LOCAL_SVID_ENVIRONMENT"
	envKeyFile     = "LOCAL_SVID_KEY_FILE"
	envTrustDomain = "LOCAL_SVID_TRUST_DOMAIN"
	envIssuer      = "LOCAL_SVID_ISSUER"
	envTenantID    = "LOCAL_SVID_TENANT_ID"
	envAgentID     = "LOCAL_SVID_AGENT_ID"
	envTTLSeconds  = "LOCAL_SVID_TTL_SECONDS"
	envOutFile     = "LOCAL_SVID_TOKEN_FILE"
	envAudience    = "LOCAL_SVID_AUDIENCE"

	// envAgentVersionID is the optional agent version the SVID proves.
	envAgentVersionID = "LOCAL_SVID_AGENT_VERSION_ID"

	// audienceToolGateway is the Tool Gateway's only accepted JWT-SVID audience (cmd/tool-gw)
	// and the default; audienceControlAPI is control-api's (its local agent bearer path).
	audienceToolGateway = "tool-gw"
	audienceControlAPI  = "control-api"
	// defaultTTL is the token lifetime when none is given.
	defaultTTL = 600 * time.Second
	// maxTTLSeconds is the longest lifetime that can be asked for, in whole seconds.
	maxTTLSeconds = int(wim.MaxTokenLifetime / time.Second)
	// retryDelay is the wait after a failed refresh in loop mode.
	retryDelay = 5 * time.Second
	// maxKeyFileBytes bounds the private key file read.
	maxKeyFileBytes = 64 << 10
	tokenFileMode   = 0o600
)

// errUsage marks a usage or configuration error (exit status 2).
var errUsage = errors.New("configuration error")

// audiences is the closed set of aud claims this command mints. It is matched exactly (no
// case folding or trimming); nothing outside it can be asked for.
var audiences = []string{audienceToolGateway, audienceControlAPI}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(realMain(ctx, os.Args[1:], os.Getenv, host{stdout: os.Stdout, stderr: os.Stderr, now: time.Now, sleep: sleepContext}))
}

// host is what the command touches besides the file system; tests replace it.
type host struct {
	stdout io.Writer
	stderr io.Writer
	now    func() time.Time
	// sleep waits d or until ctx ends (then it returns ctx's error).
	sleep func(ctx context.Context, d time.Duration) error
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// realMain is main without the process exit.
func realMain(ctx context.Context, args []string, getenv func(string) string, rt host) int {
	err := run(ctx, args, getenv, rt)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprintln(rt.stderr, "local-svid:", err)
		return 2
	default:
		fmt.Fprintln(rt.stderr, "local-svid:", err)
		return 1
	}
}

// config is the validated configuration.
type config struct {
	workload wim.WorkloadID
	audience string
	ttl      time.Duration
	out      string
	once     bool
	stdout   bool
}

func usagef(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errUsage, fmt.Sprintf(format, args...))
}

func run(ctx context.Context, args []string, getenv func(string) string, rt host) error {
	// Checked before anything is read: this tool exists for local development only.
	environment := getenv(envEnvironment)
	if !wim.LocalIssuerAllowed(environment) {
		return usagef("refusing to start: %s must be exactly \"local\" (it is %q); this tool mints local-development agent tokens only", envEnvironment, environment)
	}
	cfg, issuer, err := load(args, getenv, environment, rt)
	if err != nil {
		return err
	}
	if cfg.once {
		return mintOnce(cfg, issuer, rt)
	}
	return loop(ctx, cfg, issuer, rt)
}

// load parses the flags and environment, reads the key and builds the mint.
func load(args []string, getenv func(string) string, environment string, rt host) (config, *wim.LocalIssuer, error) {
	flags := flag.NewFlagSet("local-svid", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	keyFile := flags.String("key-file", getenv(envKeyFile), "")
	trustDomain := flags.String("trust-domain", getenv(envTrustDomain), "")
	issuerName := flags.String("issuer", getenv(envIssuer), "")
	tenantID := flags.String("tenant-id", getenv(envTenantID), "")
	agentID := flags.String("agent-id", getenv(envAgentID), "")
	agentVersionID := flags.String("agent-version-id", getenv(envAgentVersionID), "")
	audienceName := flags.String("audience", getenv(envAudience), "")
	ttlSeconds := flags.String("ttl-seconds", getenv(envTTLSeconds), "")
	out := flags.String("out", getenv(envOutFile), "")
	once := flags.Bool("once", false, "")
	stdout := flags.Bool("stdout", false, "")
	if err := flags.Parse(args); err != nil {
		return config{}, nil, usagef("%v", err)
	}
	if flags.NArg() != 0 {
		return config{}, nil, usagef("unexpected argument %q", flags.Arg(0))
	}
	for _, required := range []struct{ value, flag, env string }{
		{*keyFile, "--key-file", envKeyFile}, {*trustDomain, "--trust-domain", envTrustDomain}, {*issuerName, "--issuer", envIssuer},
		{*tenantID, "--tenant-id", envTenantID}, {*agentID, "--agent-id", envAgentID},
	} {
		if required.value == "" {
			return config{}, nil, usagef("%s (or %s) is required", required.flag, required.env)
		}
	}
	audience := *audienceName
	if audience == "" {
		audience = audienceToolGateway
	}
	if !slices.Contains(audiences, audience) {
		return config{}, nil, usagef("--audience (or %s) must be one of %s", envAudience, strings.Join(audiences, ", "))
	}
	cfg := config{workload: wim.WorkloadID{TenantID: *tenantID, AgentID: *agentID, AgentVersionID: *agentVersionID}, audience: audience, ttl: defaultTTL, out: *out, once: *once, stdout: *stdout}
	if *ttlSeconds != "" {
		// Bounded as an integer before it becomes a duration: a value large enough to
		// overflow the multiplication must not wrap into the accepted range.
		seconds, err := strconv.Atoi(*ttlSeconds)
		if err != nil || seconds < 1 || seconds > maxTTLSeconds {
			return config{}, nil, usagef("--ttl-seconds (or %s) must be an integer in 1..%d", envTTLSeconds, maxTTLSeconds)
		}
		cfg.ttl = time.Duration(seconds) * time.Second
	}
	if cfg.stdout && !cfg.once {
		return config{}, nil, usagef("--stdout is allowed only with --once")
	}
	if cfg.out == "" && !cfg.stdout {
		return config{}, nil, usagef("--out (or %s) is required unless --once --stdout", envOutFile)
	}
	td, err := spiffeid.TrustDomainFromString(*trustDomain)
	if err != nil || td.Name() != *trustDomain {
		return config{}, nil, usagef("--trust-domain (or %s) is not a valid SPIFFE trust domain", envTrustDomain)
	}
	if _, err = cfg.workload.SPIFFEID(td); err != nil {
		return config{}, nil, usagef("--tenant-id, --agent-id and --agent-version-id must be lowercase UUIDv7 values")
	}
	key, err := readKey(*keyFile, rt.stderr)
	if err != nil {
		return config{}, nil, err
	}
	issuer, err := wim.NewLocalIssuer(environment, td, audience, *issuerName, key, rt.now)
	if err != nil {
		return config{}, nil, usagef("%v", err)
	}
	return cfg, issuer, nil
}

// readKey reads the private key file. Its errors and its warning name the setting, never
// the content. A file whose mode is open to group or others is reported on stderr with one
// WARN line and read all the same: compose mounts secret files with wider modes.
func readKey(path string, stderr io.Writer) (*ecdsa.PrivateKey, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-set key file flag or env var, not request input
	if err != nil {
		return nil, usagef("--key-file (or %s) is unreadable", envKeyFile)
	}
	defer func() { _ = f.Close() }()
	if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(stderr, "local-svid: WARN: --key-file (or %s) has a mode open to group or others (%04o); whoever can read it can mint agent tokens for this gateway, so keep it to its owner (0600) where the mount allows\n",
			envKeyFile, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil || len(raw) > maxKeyFileBytes {
		return nil, usagef("--key-file (or %s) is unreadable", envKeyFile)
	}
	parsed, err := wim.ParseLocalIssuerPrivateKeyPEM(raw)
	if err != nil {
		return nil, usagef("--key-file (or %s) must hold one SEC1 or PKCS#8 PEM block with an ECDSA P-256 private key", envKeyFile)
	}
	return parsed, nil
}

// mintOnce mints one token and writes it to the file, standard output, or both.
func mintOnce(cfg config, issuer *wim.LocalIssuer, rt host) error {
	token, err := issuer.Mint(cfg.workload, cfg.ttl)
	if err != nil {
		return fmt.Errorf("mint failed: %w", err)
	}
	if cfg.out != "" {
		if err = writeToken(cfg.out, token); err != nil {
			return err
		}
		logWritten(cfg, rt)
	}
	if cfg.stdout {
		if _, err = fmt.Fprintln(rt.stdout, token); err != nil {
			return errors.New("writing the token to standard output failed")
		}
	}
	return nil
}

// loop keeps the token file fresh until ctx ends: a rewrite every 2/3 of the ttl, and a
// retry after retryDelay when a refresh fails. The first write must succeed.
func loop(ctx context.Context, cfg config, issuer *wim.LocalIssuer, rt host) error {
	interval := cfg.ttl * 2 / 3
	first := true
	for {
		wait := interval
		token, err := issuer.Mint(cfg.workload, cfg.ttl)
		if err == nil {
			err = writeToken(cfg.out, token)
		} else {
			err = fmt.Errorf("mint failed: %w", err)
		}
		switch {
		case err == nil:
			logWritten(cfg, rt)
		case first:
			return err
		default:
			fmt.Fprintf(rt.stderr, "local-svid: refresh failed, retrying in %s: %v\n", retryDelay, err)
			wait = min(retryDelay, interval)
		}
		first = false
		if rt.sleep(ctx, wait) != nil {
			return nil // interrupted
		}
	}
}

func logWritten(cfg config, rt host) {
	fmt.Fprintf(rt.stderr, "local-svid: wrote a token for agent %s of tenant %s, audience %s, to %s (expires %s)\n",
		cfg.workload.AgentID, cfg.workload.TenantID, cfg.audience, cfg.out, rt.now().Add(cfg.ttl).UTC().Format(time.RFC3339))
}

// writeToken replaces path with token atomically: a temporary file in the same directory
// (mode 0600), synced, then renamed over path. Errors name the path, never the token.
func writeToken(path, token string) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".local-svid-*.tmp")
	if err != nil {
		return fmt.Errorf("cannot create a temporary file next to %s", path)
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err = tmp.Chmod(tokenFileMode); err != nil {
		return fmt.Errorf("cannot set the mode of the temporary file for %s", path)
	}
	if _, err = tmp.WriteString(token); err != nil {
		return fmt.Errorf("cannot write the temporary file for %s", path)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("cannot sync the temporary file for %s", path)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("cannot close the temporary file for %s", path)
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("cannot replace %s", path)
	}
	return nil
}
