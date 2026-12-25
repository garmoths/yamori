// Package build holds the name and the version of the program.
package build

import (
	"runtime"
	"runtime/debug"
	"sync"
)

// Name is what people see in the interface: change it here and the pages and the
// lettering follow. The command, the settings and the service keep their name, and the
// gecko stands in web/static/mark.svg. Write letters
// that have a special capital form as capitals, for example "SEZGİ".
const Name = "Yamori"

// Number is raised with every release. CHANGELOG.md names what changed.
const Number = "0.15.0"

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
	s := "yamori " + Number + " " + runtime.GOOS + "/" + runtime.GOARCH
	if c := Commit(); c != "" {
		s += " " + c
	}
	return s
}
