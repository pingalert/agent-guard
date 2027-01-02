package identity

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxReturnPathBytes bounds the page a sign-in returns to.
const maxReturnPathBytes = 2048

var encodedOctet = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// SafeReturnPath returns raw when it is a same-origin path a sign-in may return to, else "/". The rules are the
// console's (console/lib/session/return-path.ts), and one table of cases pins both (testdata/return_paths.json):
// raw is at most 2048 bytes of valid UTF-8 and starts with "/"; after one percent-decode it is valid UTF-8, does not
// start with "//", and holds no "\", no control or format character (Unicode Cc or Cf) and no "%xx". A safe path is
// returned unchanged, so an escaped query delimiter keeps its meaning.
func SafeReturnPath(raw string) string {
	if len(raw) > maxReturnPathBytes || !strings.HasPrefix(raw, "/") || !utf8.ValidString(raw) {
		return "/"
	}
	path, err := url.PathUnescape(raw)
	if err != nil || !utf8.ValidString(path) {
		return "/"
	}
	if strings.HasPrefix(path, "//") || strings.Contains(path, `\`) || encodedOctet.MatchString(path) {
		return "/"
	}
	for _, r := range path {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return "/"
		}
	}
	return raw
}
