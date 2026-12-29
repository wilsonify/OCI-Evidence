package workers

import (
	"context"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRunCommandRejectsNonBaseName(t *testing.T) {
	if _, err := RunCommand(context.Background(), "../bin/sh"); err == nil {
		t.Fatal("expected an invalid binary name to be rejected")
	}
}

func TestResolveBinaryUsesTrustedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("trusted system directories are POSIX paths")
	}

	path, err := resolveBinary("sh")
	if err != nil {
		t.Fatalf("expected sh to resolve: %v", err)
	}
	if !filepath.IsAbs(path) {
		t.Fatalf("expected an absolute path, got %q", path)
	}
}
