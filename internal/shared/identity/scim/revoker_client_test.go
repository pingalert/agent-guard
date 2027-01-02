package scim

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// TestValkeyRevokerWithClientRequiresAuth (F5): the SCIM revoker refuses a nil client and one without AUTH.
func TestValkeyRevokerWithClientRequiresAuth(t *testing.T) {
	if _, err := NewValkeyRevokerWithClient(nil, "ns:"); err == nil {
		t.Fatal("nil client accepted")
	}
	if _, err := NewValkeyRevokerWithClient(testClient(t, "127.0.0.1:6390", ""), "ns:"); err == nil {
		t.Fatal("client without AUTH accepted")
	}
	if _, err := NewValkeyRevokerWithClient(testClient(t, "127.0.0.1:6390", "pw"), "ns:"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewValkeyRevoker("127.0.0.1:6390", "", "ns:"); err == nil {
		t.Fatal("plain-TCP revoker without a password accepted")
	}
}

// sessionKeys is a session store's key space, answered as Valkey does: SCAN looks at COUNT keys a round whatever they are,
// and returns those with the pattern's prefix.
type sessionKeys struct {
	mu   sync.Mutex
	keys []string
	at   map[string]string
}

func (k *sessionKeys) set(key, value string) {
	if _, there := k.at[key]; !there {
		k.keys = append(k.keys, key)
	}
	if k.at == nil {
		k.at = map[string]string{}
	}
	k.at[key] = value
}

// signIn stores a session as identity.ValkeyStore does: the record, the index key and the set.
func (k *sessionKeys) signIn(t *testing.T, s identity.Session) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	k.set("ns:session:id:"+s.ID, string(raw))
	k.set("ns:session:t/"+s.TenantID+"/p/"+s.PrincipalID+"/"+s.ID, s.ID)
	k.set("ns:session:set:t/"+s.TenantID+"/p/"+s.PrincipalID, "")
}

func (k *sessionKeys) reply(args []string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	bulk := func(values []string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(values))
		for _, v := range values {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(v), v)
		}
		return b.String()
	}
	switch args[0] {
	case "SCAN":
		from, _ := strconv.Atoi(args[1])
		count, _ := strconv.Atoi(args[5])
		to := min(from+count, len(k.keys))
		var page []string
		for _, key := range k.keys[from:to] {
			if _, there := k.at[key]; there && strings.HasPrefix(key, strings.TrimSuffix(args[3], "*")) {
				page = append(page, key)
			}
		}
		if to == len(k.keys) {
			to = 0
		}
		cursor := strconv.Itoa(to)
		return "*2\r\n$" + strconv.Itoa(len(cursor)) + "\r\n" + cursor + "\r\n" + bulk(append(page, page...)) // SCAN may repeat a key
	case "MGET":
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(args)-1)
		for _, key := range args[1:] {
			if v, there := k.at[key]; there {
				fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(v), v)
			} else {
				b.WriteString("$-1\r\n")
			}
		}
		return b.String()
	case "DEL":
		if _, there := k.at[args[1]]; !there {
			return ":0\r\n"
		}
		delete(k.at, args[1])
		return ":1\r\n"
	}
	return "-ERR unknown command\r\n"
}

// TestValkeyRevokerOnSharedClient (F16): Find reads what the records of the tenant's sessions hold, page by page, and
// changes nothing; End deletes each session with its index key and counts those that were there. Without a context
// deadline a pass is still bounded by 5 s, so an endless SCAN ends in ErrUnavailable within 2 x 5 s + 1 s.
func TestValkeyRevokerOnSharedClient(t *testing.T) {
	store := &sessionKeys{}
	const people = 2500
	for i := range people {
		store.signIn(t, identity.Session{ID: fmt.Sprint("s", i), TenantID: "t1", PrincipalID: fmt.Sprint("p", i), Subject: fmt.Sprint("subject-", i), UserName: fmt.Sprint("user-", i)})
	}
	store.signIn(t, identity.Session{ID: "b", TenantID: "t2", PrincipalID: "p1", Subject: "subject-1", UserName: "user-1"})
	store.set("ns:session:t/t1/p/p1/gone", "gone")
	store.set("ns:session:t/t1/p/p1/broken", "broken")
	store.set("ns:session:id:broken", `{"tenant_id":`)
	store.set("ns:session:t/t1/p/p1/foreign", "foreign")
	store.set("ns:session:id:foreign", `{"tenant_id":"t2","subject":"subject-1","user_name":"user-1"}`)
	f := startStoreFake(t, store.reply)
	rev, err := NewValkeyRevokerWithClient(testClient(t, f.addr(), "pw"), "ns:")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	total := 0
	found, err := rev.Find(ctx, "t1", func(s LiveSession) bool {
		total++
		return s.PrincipalID == "p1" || s.Subject == "subject-7" || s.UserName == "user-2499"
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(found, func(a, b LiveSession) int { return strings.Compare(a.ID, b.ID) })
	want := []LiveSession{
		{ID: "broken", TenantID: "t1", PrincipalID: "p1"}, {ID: "gone", TenantID: "t1", PrincipalID: "p1"},
		{ID: "s1", TenantID: "t1", PrincipalID: "p1", Subject: "subject-1", UserName: "user-1"},
		{ID: "s2499", TenantID: "t1", PrincipalID: "p2499", Subject: "subject-2499", UserName: "user-2499"},
		{ID: "s7", TenantID: "t1", PrincipalID: "p7", Subject: "subject-7", UserName: "user-7"},
	}
	if total != people+2 || !slices.Equal(found, want) {
		t.Fatalf("Find saw %d sessions and picked %+v, want %+v", total, found, want)
	}
	if scans, reads := len(f.named("SCAN")), len(f.named("MGET")); scans != 8 || reads != 26 || len(f.named("DEL")) != 0 {
		t.Fatalf("Find took %d SCAN and %d MGET, want 8 and 26, and no DEL", scans, reads)
	}
	if n, err := rev.End(ctx, "t1", found); err != nil || n != 4 { // the record of "gone" is not there
		t.Fatalf("End = %d %v, want 4", n, err)
	}
	for _, s := range want {
		if _, there := store.at["ns:session:id:"+s.ID]; there {
			t.Errorf("the record of %s is still there", s.ID)
		}
		if _, there := store.at["ns:session:t/t1/p/"+s.PrincipalID+"/"+s.ID]; there {
			t.Errorf("the index key of %s is still there", s.ID)
		}
	}
	if left, err := rev.Find(ctx, "t2", func(LiveSession) bool { return true }); err != nil || len(left) != 1 {
		t.Fatalf("tenant t2 has %+v %v, want its session", left, err)
	}
	for _, tenant := range []string{"", "*", "t?", "t[1]"} {
		if _, err := rev.Find(ctx, tenant, func(LiveSession) bool { return true }); !errors.Is(err, ErrUnavailable) {
			t.Errorf("Find in tenant %q = %v", tenant, err)
		}
	}

	slow := startStoreFake(t, func(args []string) string {
		time.Sleep(300 * time.Millisecond)
		return "*2\r\n$1\r\n1\r\n*0\r\n"
	})
	rs, _ := NewValkeyRevokerWithClient(testClient(t, slow.addr(), "pw"), "ns:")
	result := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := rs.Find(ctx, "t1", func(LiveSession) bool { return true })
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("endless SCAN: %v", err)
		}
		if d := time.Since(start); d > 11*time.Second {
			t.Fatalf("endless SCAN ended after %v, past 2 x 5 s + 1 s", d)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("endless SCAN not bounded within 30 s")
	}
}

// storeFake is a RESP listener for the shared client (the pattern of propagate_test.go's fakeValkey): AUTH is
// answered +OK, every other command by reply ("" closes the connection without a reply); it records the commands
// and counts accepted connections.
type storeFake struct {
	ln      net.Listener
	reply   func(args []string) string
	mu      sync.Mutex
	cmds    [][]string
	accepts int
}

func startStoreFake(t *testing.T, reply func(args []string) string) *storeFake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &storeFake{ln: ln, reply: reply}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepts++
			f.mu.Unlock()
			go f.serve(conn)
		}
	}()
	return f
}

func (f *storeFake) addr() string { return f.ln.Addr().String() }

func (f *storeFake) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		args, err := readStoreCommand(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, args)
		f.mu.Unlock()
		out := "+OK\r\n"
		if !strings.EqualFold(args[0], "AUTH") {
			out = f.reply(args)
		}
		if out == "" {
			return
		}
		if _, err := io.WriteString(conn, out); err != nil {
			return
		}
	}
}

// named returns the recorded commands named name.
func (f *storeFake) named(name string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.cmds {
		if strings.EqualFold(c[0], name) {
			out = append(out, c)
		}
	}
	return out
}

func (f *storeFake) acceptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepts
}

func readStoreCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "*") {
		return nil, errors.New("bad command")
	}
	n, _ := strconv.Atoi(strings.TrimSpace(line[1:]))
	args := make([]string, 0, n)
	for range n {
		head, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, _ := strconv.Atoi(strings.TrimSpace(head[1:]))
		buf := make([]byte, size+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:size]))
	}
	return args, nil
}

// testClient builds a client on addr (tests may call valkey.New; binaries use valkey.Shared).
func testClient(t *testing.T, addr, password string) *valkey.Client {
	t.Helper()
	c, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
