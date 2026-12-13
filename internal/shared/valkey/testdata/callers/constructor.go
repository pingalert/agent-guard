package fixture

import "github.com/pingalert/agent-guard/internal/shared/identity"

func plaintext() { _, _ = identity.NewValkeyStore("valkey:6379", "pw", "session:") }
