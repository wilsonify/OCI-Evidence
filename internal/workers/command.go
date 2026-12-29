package workers

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// trustedBinaryDirs are fixed, system-owned directories. Worker binaries are
// resolved only from these paths, never from the ambient PATH environment.
var trustedBinaryDirs = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

func resolveBinary(name string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", fmt.Errorf("invalid worker binary name %q", name)
	}

	for _, dir := range trustedBinaryDirs {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		return candidate, nil
	}

	return "", fmt.Errorf("worker binary %q not found in trusted directories", name)
}

// RunCommand executes a worker binary by absolute path after resolving it from
// fixed system directories. It returns the combined command output.
func RunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	binary, err := resolveBinary(name)
	if err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, binary, args...).CombinedOutput()
}
