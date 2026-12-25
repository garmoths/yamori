package parse

import (
	"testing"
	"time"
)

func TestSharedApacheLog(t *testing.T) {
	const rest = ` - - [24/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "x"`
	for in, want := range map[string][2]any{
		"a.example:80 203.0.113.9": {"203.0.113.9", "a.example"}, "a.example:443 2001:db8::1": {"2001:db8::1", "a.example"},
		"203.0.113.9": {"203.0.113.9", nil}, "2001:db8::1": {"2001:db8::1", nil},
	} {
		ev, err := Nginx(in+rest, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := [2]any{ev.Fields["src_ip"], ev.Fields["cs-host"]}; got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}
