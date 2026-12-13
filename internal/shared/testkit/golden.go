package testkit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

type GoldenLoader struct{ root *os.Root }

func NewGoldenLoader(root string) (*GoldenLoader, error) {
	rooted, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	return &GoldenLoader{root: rooted}, nil
}

func (g *GoldenLoader) Close() error { return g.root.Close() }

func (g *GoldenLoader) Load(name string) ([]byte, error) {
	if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || name == "." {
		return nil, errors.New("unsafe golden path")
	}
	for _, part := range strings.Split(filepath.ToSlash(name), "/") {
		if part == ".." || part == "." {
			return nil, errors.New("unsafe golden path")
		}
	}
	return g.root.ReadFile(name)
}
