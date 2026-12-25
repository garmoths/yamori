// Package build says which version of Nazar this is.
package build

import (
	"runtime"
	"runtime/debug"
	"sync"
)

// Number is raised with every release. CHANGELOG.md names what changed.
const Number = "0.9.0"

// Commit returns the start of the revision this program was built from, or "".
var Commit = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	rev, changed := "", ""
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value[:min(8, len(s.Value))]
		case "vcs.modified":
			if s.Value == "true" {
				changed = "+"
			}
		}
	}
	if rev == "" {
		return ""
	}
	return rev + changed
})

// String describes the program in one line.
func String() string {
	s := "nazar " + Number + " " + runtime.GOOS + "/" + runtime.GOARCH
	if c := Commit(); c != "" {
		s += " " + c
	}
	return s
}
