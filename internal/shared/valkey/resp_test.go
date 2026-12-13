package valkey

import (
	"bufio"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// TestReplyBounds (F13): a huge bulk, a huge array, deep nesting, an endless line, bad CRLF and a bad integer are
// refused without reading the announced body, and so are replies whose elements are each within bounds but whose
// whole exceeds MaxReplyBytes or MaxReplyItems; a 4 MiB bulk and a SCAN-shaped reply read.
func TestReplyBounds(t *testing.T) {
	read := func(s string, b *replyBudget) (Value, error) {
		return readValue(bufio.NewReader(strings.NewReader(s)), 0, b)
	}
	bulk := func(n int) string { return "$" + strconv.Itoa(n) + "\r\n" + strings.Repeat("a", n) + "\r\n" }
	var items100x100, items100x100x2 strings.Builder
	items100x100.WriteString("*100\r\n")
	items100x100x2.WriteString("*100\r\n")
	for range 100 {
		items100x100.WriteString("*100\r\n" + strings.Repeat(":1\r\n", 100))
		items100x100x2.WriteString("*100\r\n" + strings.Repeat("*2\r\n:1\r\n:1\r\n", 100))
	}
	for _, c := range []struct {
		name   string
		reply  string
		budget *replyBudget
	}{
		{"bulk over 4 MiB, no body", "$4194305\r\n", newReplyBudget()},
		// The per-array bound alone: with newReplyBudget the aggregate item budget (equal to MaxArrayLen) would
		// refuse *10001 first, so this case gives the reply a larger item budget.
		{"array over 10000", "*10001\r\n", &replyBudget{bytes: MaxReplyBytes, items: 2 * MaxArrayLen}},
		{"three nested arrays", "*1\r\n*1\r\n*1\r\n:1\r\n", newReplyBudget()},
		{"5000-byte line", "+" + strings.Repeat("a", 5000) + "\r\n", newReplyBudget()},
		{"bad CRLF", "$3\r\nabcXY", newReplyBudget()},
		{"bad integer", ":12x\r\n", newReplyBudget()},
		{"three 2 MiB bulks", "*3\r\n" + strings.Repeat(bulk(2<<20), 3), newReplyBudget()},
		{"100 x 100 integers (10 100 items at depth 2)", items100x100.String(), newReplyBudget()},
		{"100 x 100 x 2 integers (depth 3)", items100x100x2.String(), newReplyBudget()},
		{"no CRLF", "+OK\n", newReplyBudget()},
		{"unknown type", "?x\r\n", newReplyBudget()},
	} {
		if v, err := read(c.reply, c.budget); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s: %d items, %v; want ErrProtocol", c.name, len(v.Items), err)
		}
	}
	v, err := read(bulk(MaxBulkBytes), newReplyBudget())
	if err != nil || len(v.Str) != MaxBulkBytes {
		t.Fatalf("4 MiB bulk: %d bytes, %v", len(v.Str), err)
	}
	v, err = read("*2\r\n$1\r\n0\r\n*2\r\n$3\r\nk:1\r\n$3\r\nk:2\r\n", newReplyBudget())
	if err != nil || v.Kind != KindArray || v.Items[0].Str != "0" || len(v.Items[1].Items) != 2 || v.Items[1].Items[1].Str != "k:2" {
		t.Fatalf("SCAN reply: %+v %v", v, err)
	}
	if v, err := read("$-1\r\n", newReplyBudget()); err != nil || !v.Null {
		t.Fatalf("nil bulk: %+v %v", v, err)
	}
	if n, ok := (Value{Kind: KindInt, Str: "-42"}).Int(); !ok || n != -42 {
		t.Fatalf("Int: %d %t", n, ok)
	}
}
