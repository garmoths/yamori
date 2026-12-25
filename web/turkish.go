package web

import (
	"regexp"
	"strings"
	"sync"
)

var entry = regexp.MustCompile(`(?:'((?:[^'\\]|\\.)*)'|([A-Za-z_]\w*)): (?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`)

// Turkish reads the translations of the interface, so that the terminal uses the same words.
var Turkish = sync.OnceValue(func() map[string]string {
	b, err := Files.ReadFile("static/i18n.js")
	if err != nil {
		panic(err) // embedded at build time
	}
	body, _, _ := strings.Cut(string(b), "\n};")
	plain := strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`)
	out := map[string]string{}
	for _, m := range entry.FindAllStringSubmatch(body, -1) {
		out[plain.Replace(m[1]+m[2])] = plain.Replace(m[3] + m[4])
	}
	return out
})
