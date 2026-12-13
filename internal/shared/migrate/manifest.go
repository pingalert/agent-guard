package migrate

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// migrationFiles holds manifests/<module>.yaml and the SQL under sql/ (shared
// SQL at sql/NNNN_<name>.*.sql, module SQL at sql/modules/<module>/NNNN_<name>.*.sql).
//
//go:embed manifests/*.yaml sql
var migrationFiles embed.FS

// moduleOrder is the fixed execution order: shared first, then governance.
var moduleOrder = []string{"shared", "governance"}

type Migration struct {
	Module   string `yaml:"-"`
	Version  int    `yaml:"version"`
	Name     string `yaml:"name"`
	Phase    string `yaml:"phase"`
	Checksum string `yaml:"-"`
}

type Manifest struct {
	Module     string      `yaml:"module"`
	Migrations []Migration `yaml:"migrations"`
}

func ParseManifest(data []byte) (Manifest, error) {
	var m Manifest
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&m); err != nil {
		return m, errors.New("invalid migration manifest")
	}
	if m.Module != "shared" && m.Module != "governance" {
		return m, errors.New("unknown migration module")
	}
	seen := map[int]bool{}
	lastPhase := "expand"
	for i := range m.Migrations {
		v := &m.Migrations[i]
		if v.Version < 1 || v.Name == "" || (v.Phase != "expand" && v.Phase != "contract") {
			return m, errors.New("invalid migration entry")
		}
		if seen[v.Version] {
			return m, fmt.Errorf("duplicate migration version in %s", m.Module)
		}
		seen[v.Version] = true
		if v.Version != i+1 {
			return m, errors.New("migration versions must be contiguous")
		}
		if lastPhase == "contract" && v.Phase == "expand" {
			return m, errors.New("expand migration after contract")
		}
		lastPhase = v.Phase
		v.Module = m.Module
	}
	return m, nil
}

func ParseManifestFile(path string) (Manifest, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path is the in-repo migrations manifest chosen by the caller, not request input
	if err != nil {
		return Manifest{}, errors.New("migration manifest unavailable")
	}
	return ParseManifest(data)
}

func EmbeddedSQL(name string) ([]byte, error) {
	if filepath.Base(name) != name {
		return nil, errors.New("invalid migration filename")
	}
	return migrationFiles.ReadFile("sql/" + name)
}

// sqlPath namespaces module SQL so module and shared version numbers never collide.
func (m Migration) sqlPath(direction string) string {
	name := fmt.Sprintf("%04d_%s.%s.sql", m.Version, m.Name, direction)
	if m.Module == "shared" {
		return "sql/" + name
	}
	return "sql/modules/" + m.Module + "/" + name
}

// Load returns every control migration in the fixed execution order: shared
// first, then governance. It takes no entitlement input, so module migrations run
// even when their pack is off.
func Load() ([]Migration, error) {
	return load(migrationFiles)
}

func load(source fs.FS) ([]Migration, error) {
	var all []Migration
	for _, module := range moduleOrder {
		data, err := fs.ReadFile(source, "manifests/"+module+".yaml")
		if err != nil {
			return nil, errors.New("embedded migration manifest unavailable")
		}
		m, err := ParseManifest(data)
		if err != nil {
			return nil, err
		}
		if m.Module != module {
			return nil, errors.New("embedded migration manifest module mismatch")
		}
		for i := range m.Migrations {
			v := &m.Migrations[i]
			body, err := fs.ReadFile(source, v.sqlPath("up"))
			if err != nil {
				return nil, fmt.Errorf("migration SQL missing for %s/%d", v.Module, v.Version)
			}
			if _, err := fs.ReadFile(source, v.sqlPath("down")); err != nil {
				return nil, fmt.Errorf("down SQL missing for %s/%d", v.Module, v.Version)
			}
			sum := sha256.Sum256(body)
			v.Checksum = hex.EncodeToString(sum[:])
		}
		all = append(all, m.Migrations...)
	}
	return all, nil
}
