package fixture

// A file inside a store's own package calls its plaintext constructor unqualified.
func samePackage() { _, _ = NewValkeyStore("valkey:6379", "pw") }
