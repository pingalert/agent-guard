package testkit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGoldenLoaderRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "valid.json"), []byte("inside"), 0600); err != nil {
		t.Fatal(err)
	}
	loader, err := NewGoldenLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := loader.Close(); err != nil {
			t.Error(err)
		}
	})
	if got, err := loader.Load("valid.json"); err != nil || string(got) != "inside" {
		t.Fatalf("rooted load = %q, %v", got, err)
	}
	for _, path := range []string{"../outside", "nested/../../outside", "/etc/passwd", "", "valid.json/../valid.json"} {
		if _, err := loader.Load(path); err == nil {
			t.Errorf("Load(%q) accepted unsafe path", path)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := loader.Load("escape"); err == nil {
		t.Error("symlink escape accepted")
	}
}

func TestGoldenLoaderRootReplacementRemainsConfined(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "data"), []byte("inside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "data"), []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	loader, err := NewGoldenLoader(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := loader.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := os.Rename(root, filepath.Join(parent, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	if got, err := loader.Load("data"); err != nil || string(got) != "inside" {
		t.Fatalf("root swap read = %q, %v", got, err)
	}
}
