package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	_ "github.com/lib/pq"
)

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "up" && os.Args[1] != "version" && os.Args[1] != "down") {
		fmt.Fprintln(os.Stderr, "usage: migrate up|version|down")
		os.Exit(2)
	}
	path := os.Getenv("MIGRATION_DATABASE_URL_FILE")
	if path == "" {
		path = "/var/run/secrets/migrate/database-url"
	}
	secret, err := os.ReadFile(path) // #nosec G304 G703 -- path is the operator-set MIGRATION_DATABASE_URL_FILE env var or a fixed default, not request input
	if err != nil {
		fmt.Fprintln(os.Stderr, "migration secret unavailable")
		os.Exit(1)
	}
	db, err := sql.Open("postgres", strings.TrimSpace(string(secret)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "migration database unavailable")
		os.Exit(1)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := migrate.Runner{DB: db, LockTimeout: 15 * time.Second, Log: func(module string, version int, checksum string, duration time.Duration, result string) {
		fmt.Printf("module=%s version=%d checksum=%s duration=%s result=%s\n", module, version, checksum, duration.Round(time.Millisecond), result)
	}}
	switch os.Args[1] {
	case "up":
		err = r.Up(ctx)
	case "version":
		var versions []migrate.ModuleVersion
		versions, err = r.Versions(ctx)
		for _, v := range versions {
			fmt.Printf("module=%s version=%d\n", v.Module, v.Version)
		}
	case "down":
		err = r.Down(ctx, os.Getenv("MIGRATION_ENVIRONMENT"), os.Getenv("MIGRATION_DOWN_APPROVED") == "true", os.Getenv("MIGRATION_EMPTY_DB_EVIDENCE") == "true")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
