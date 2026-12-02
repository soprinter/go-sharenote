package snp02

import (
	"os/exec"
	"strings"
	"testing"
)

// Windows refuses these names as a path element (any extension): a repo holding one cannot be checked out on
// Windows, and the Go module proxy refuses to zip a module with one ("aux" disallowed as path element component on
// Windows) — go-sharenote v2.0.0-rc.1 shipped snp02/aux.go and was unusable.
func TestNoWindowsReservedNames(t *testing.T) {
	top, err := exec.CommandContext(t.Context(), "git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("git rev-parse: %v (not a git checkout)", err)
	}
	out, err := exec.CommandContext(t.Context(), "git", "-C", strings.TrimSpace(string(top)), "ls-files").Output() //nolint:gosec // the repo's own root
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	reserved := map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}
	for i := 1; i <= 9; i++ {
		reserved["com"+string(rune('0'+i))] = true
		reserved["lpt"+string(rune('0'+i))] = true
	}
	for _, f := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		for _, el := range strings.Split(f, "/") {
			base := strings.ToLower(el)
			if i := strings.IndexByte(base, '.'); i >= 0 {
				base = base[:i]
			}
			if reserved[base] {
				t.Errorf("%s: %q is a reserved name on Windows", f, el)
			}
		}
	}
}
