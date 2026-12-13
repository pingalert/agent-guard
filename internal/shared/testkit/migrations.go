package testkit

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// LatestMigrationVersion returns the highest NNNN_*.up.sql version under dir (for example
// ../../../../migrations/modules/governance). Tests that assert where the runner lands a module
// derive the expected version from the migration files with it, so they do not need editing each
// time a migration is added.
func LatestMigrationVersion(dir string) (int, error) {
	files, err := filepath.Glob(filepath.Join(dir, "[0-9]*.up.sql"))
	if err != nil {
		return 0, err
	}
	if len(files) == 0 {
		return 0, fmt.Errorf("no migrations under %s", dir)
	}
	latest := 0
	for _, p := range files {
		n, err := strconv.Atoi(strings.SplitN(filepath.Base(p), "_", 2)[0])
		if err != nil {
			return 0, fmt.Errorf("parse migration version from %s: %w", p, err)
		}
		if n > latest {
			latest = n
		}
	}
	return latest, nil
}
