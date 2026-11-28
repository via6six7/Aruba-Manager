package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAppSourceArchiveIsDeterministicAndExportable(t *testing.T) {
	root := filepath.Join("..", "app-source")
	first, err := buildAppSourceArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildAppSourceArchive(root)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("application source archive is not reproducible")
	}
	if path := os.Getenv("ARUBA_EXPORT_APP_ARCHIVE"); path != "" {
		if err := os.WriteFile(path, first, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
