package valkey

import (
	"bufio"
	"errors"
	"io"
	"strconv"
)

// Kind is a RESP2 reply type.
type Kind byte

const (
	KindSimple Kind = '+'
	KindError  Kind = '-'
	KindInt    Kind = ':'
	KindBulk   Kind = '$'
	KindArray  Kind = '*'
)

// Value is one RESP2 reply. Str holds a simple string, an error message, an integer's digits or a bulk string;
// Null marks a nil bulk or array; Items holds an array's elements (an element may be a KindError value).
type Value struct {
	Kind  Kind
	Str   string
	Null  bool
	Items []Value
}

// Int returns an integer reply's value.
func (v Value) Int() (int64, bool) {
	if v.Kind != KindInt {
		return 0, false
	}
	n, err := strconv.ParseInt(v.Str, 10, 64)
	return n, err == nil
}

// encode writes one command as a RESP2 array of bulk strings.
func encode(args []string) []byte {
	size := 16
	for _, a := range args {
		size += len(a) + 16
	}
	b := make([]byte, 0, size)
	b = append(b, '*')
	b = strconv.AppendInt(b, int64(len(args)), 10)
	b = append(b, '\r', '\n')
	for _, a := range args {
		b = append(b, '$')
		b = strconv.AppendInt(b, int64(len(a)), 10)
		b = append(b, '\r', '\n')
		b = append(b, a...)
		b = append(b, '\r', '\n')
	}
	return b
}

// replyBudget bounds one whole reply: bytes counts every line and bulk body read, items every array element at any
// depth. Each command gets a fresh one (newReplyBudget); it is spent before anything is allocated.
type replyBudget struct{ bytes, items int }

func newReplyBudget() *replyBudget { return &replyBudget{bytes: MaxReplyBytes, items: MaxReplyItems} }

// readValue reads one reply. Lines are bounded by the reader's buffer (ReadSlice), bulk strings by MaxBulkBytes,
// arrays by MaxArrayLen, nesting by maxDepth and the whole reply by the budget b; anything else is a protocol error.
func readValue(r *bufio.Reader, depth int, b *replyBudget) (Value, error) {
	if depth > maxDepth {
		return Value{}, sentError(ErrProtocol, nil)
	}
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return Value{}, sentError(ErrProtocol, nil)
	}
	if err != nil {
		return Value{}, sentError(ErrUnavailable, err)
	}
	if b.bytes -= len(line); b.bytes < 0 {
		return Value{}, sentError(ErrProtocol, nil)
	}
	if len(line) < 3 || line[len(line)-2] != '\r' {
		return Value{}, sentError(ErrProtocol, nil)
	}
	body := string(line[1 : len(line)-2])
	v := Value{Kind: Kind(line[0])}
	switch v.Kind {
	case KindSimple, KindError:
		v.Str = body
	case KindInt:
		if _, err := strconv.ParseInt(body, 10, 64); err != nil {
			return Value{}, sentError(ErrProtocol, nil)
		}
		v.Str = body
	case KindBulk:
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > MaxBulkBytes {
			return Value{}, sentError(ErrProtocol, nil)
		}
		if n == -1 {
			v.Null = true
			return v, nil
		}
		if b.bytes -= n + 2; b.bytes < 0 {
			return Value{}, sentError(ErrProtocol, nil)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Value{}, sentError(ErrUnavailable, err)
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return Value{}, sentError(ErrProtocol, nil)
		}
		v.Str = string(buf[:n])
	case KindArray:
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 || n > MaxArrayLen {
			return Value{}, sentError(ErrProtocol, nil)
		}
		if n == -1 {
			v.Null = true
			return v, nil
		}
		if b.items -= n; b.items < 0 {
			return Value{}, sentError(ErrProtocol, nil)
		}
		v.Items = make([]Value, 0, min(n, 64))
		for range n {
			item, err := readValue(r, depth+1, b)
			if err != nil {
				return Value{}, err
			}
			v.Items = append(v.Items, item)
		}
	default:
		return Value{}, sentError(ErrProtocol, nil)
	}
	return v, nil
}
