//go:build integration

package kill

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// writeCommand and readReply moved here unchanged from store.go: the store now runs on the shared Valkey
// client, and the integration tests' flushValkey still speaks RESP itself.

func writeCommand(w io.Writer, args []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, arg := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(arg), arg)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// readReply handles the simple-string, error and bulk-string replies GET/SET/AUTH use.
func readReply(r *bufio.Reader) (string, bool, error) {
	line, err := r.ReadString('\n')
	if err != nil || len(line) < 3 || !strings.HasSuffix(line, "\r\n") {
		return "", false, errors.New("kill: malformed valkey reply")
	}
	line = strings.TrimSuffix(line, "\r\n")
	switch line[0] {
	case '+':
		return line[1:], false, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < -1 || n > maxSnapshotBytes {
			return "", false, errors.New("kill: malformed valkey bulk reply")
		}
		if n == -1 {
			return "", true, nil
		}
		buf := make([]byte, n+2)
		if _, err = io.ReadFull(r, buf); err != nil || string(buf[n:]) != "\r\n" {
			return "", false, errors.New("kill: truncated valkey bulk reply")
		}
		return string(buf[:n]), false, nil
	default:
		return "", false, errors.New("kill: valkey error reply")
	}
}
