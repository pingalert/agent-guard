package directory

// The name of a person. SCIM keeps the display name the identity provider gives; before that it stored a copy of the
// user name, which is a login and usually an e-mail address. RealName is the one rule that tells the two apart, for
// the writer (internal/shared/identity/scim) and for every reader here. Names answers for the ids people act under.

import (
	"context"
	"database/sql"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lib/pq"
)

// maxName is the longest display name in bytes, as the principals table bounds it.
const maxName = 256

// RealName returns name without its outer spaces when it can be a person's name, else "". A blank or over-long value is
// none, nor is one without a letter, or with a character that does not print or cannot be seen (nameable): a reader would
// find an empty place where the person should stand. Neither is a login: a value that holds an @ or equals login,
// whatever its case.
func RealName(name, login string) string {
	name = strings.TrimSpace(name)
	if len(name) > maxName || !utf8.ValidString(name) || strings.ContainsAny(name, "@\uFF20\uFE6B") || strings.EqualFold(name, strings.TrimSpace(login)) {
		return ""
	}
	letters, runes := false, []rune(name)
	for i, r := range runes {
		if !nameable(runes, i) {
			return ""
		}
		letters = letters || unicode.IsLetter(r)
	}
	if !letters {
		return ""
	}
	return name
}

// nameable reports whether the character at i prints and can be seen, a space inside the name included. U+200C and U+200D
// are normal spelling in Persian and Indic names: they count between a letter, or a mark that belongs to it (a virama),
// and a letter.
func nameable(name []rune, i int) bool {
	switch r := name[i]; {
	case r == '\u200C' || r == '\u200D':
		return i > 0 && i+1 < len(name) && (unicode.IsLetter(name[i-1]) || unicode.IsMark(name[i-1])) && unicode.IsLetter(name[i+1])
	case r == '\u2800' || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
		return false
	default:
		return unicode.IsPrint(r) || unicode.Is(unicode.Zs, r)
	}
}

// Names returns the real names of the tenant's people by the ids they act under, read in tx, which the caller bound
// to the tenant (tenancy.BindTx). An id is a directory entry's own id, or the id an OIDC sign-in acts as: that
// sign-in belongs to the entry of the same tenant whose external id is the provider's subject. A user name or an
// e-mail address never links the two, and the entry login_principals.directory_id names is not used, because it may
// have been found by user name: a user name passes from one person to another, and the provider can hand it on before
// SCIM has said so. The new holder's requests would then carry the former holder's name. An id without a real name is
// left out, so the caller shows what it shows for an unknown person. Someone who left keeps their name: the ids stand on older records.
func Names(ctx context.Context, tx *sql.Tx, tenantID string, ids []string) (map[string]string, error) {
	names := map[string]string{}
	wanted := make([]string, 0, len(ids))
	for _, id := range ids {
		if uuid.MatchString(id) {
			wanted = append(wanted, id)
		}
	}
	if len(wanted) == 0 {
		return names, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.id::text, p.user_name, p.display_name, 0 AS linked FROM principals p
		WHERE p.tenant_id = $1::uuid AND p.kind = 'user' AND p.id = ANY($2::uuid[])
		UNION ALL
		SELECT l.principal_id::text, p.user_name, p.display_name, 1 FROM login_principals l
		JOIN principals p ON p.tenant_id = l.tenant_id AND p.kind = 'user' AND p.external_id = l.subject
		WHERE l.tenant_id = $1::uuid AND l.protocol = 'oidc' AND l.principal_id = ANY($2::uuid[])
		ORDER BY linked, user_name`, tenantID, pq.Array(wanted))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id, login, display string
		var linked int
		if err = rows.Scan(&id, &login, &display, &linked); err != nil {
			return nil, ErrUnavailable
		}
		if name := RealName(display, login); name != "" && names[id] == "" {
			names[id] = name
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return names, nil
}
