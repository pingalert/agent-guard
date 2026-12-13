package fixture

import "github.com/pingalert/agent-guard/internal/shared/valkey"

func own() { _, _ = valkey.New(valkey.Config{Addr: "valkey:6379"}) }
