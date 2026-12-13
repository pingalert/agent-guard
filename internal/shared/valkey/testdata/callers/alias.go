package fixture

import vk "github.com/pingalert/agent-guard/internal/shared/valkey"

func aliased() { _, _ = vk.New(vk.Config{Addr: "valkey:6379"}) }
