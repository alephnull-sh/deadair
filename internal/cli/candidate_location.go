package cli

import (
	"os"
	"path/filepath"
)

// candidateLocation resolves a loaded file to a path relative to the workspace
// so an artifact outside the workspace cannot be attributed to a file in it.
func candidateLocation(file string) string {
	workspace, err := os.Getwd()
	if err != nil {
		return ""
	}
	workspace, err = filepath.EvalSymlinks(workspace)
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(file)
	if err != nil {
		return ""
	}
	if !filepath.IsAbs(resolved) {
		if filepath.VolumeName(resolved) != "" {
			return ""
		}
		resolved = filepath.Join(workspace, resolved)
	}
	relative, err := filepath.Rel(workspace, resolved)
	if err != nil || relative == "." || !filepath.IsLocal(relative) {
		return ""
	}
	return relative
}
