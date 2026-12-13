package fixture

import "github.com/pingalert/agent-guard/internal/shared/valkey"

func shared() { _, _ = valkey.Shared(valkey.Config{Addr: "valkey:6379", Password: "pw"}) }
