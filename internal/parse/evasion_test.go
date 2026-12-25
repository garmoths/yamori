package parse

import (
	"testing"
	"time"
)

// A request must not hide its payload behind a sequence that cannot be decoded.
func TestDecodeSurvivesBadSequences(t *testing.T) {
	for in, want := range map[string]string{
		"/?a=%3Cb%3E": "/?a=<b>", "/?x=%zz&a=%3Cb%3E": "/?x=%zz&a=<b>", "/?x=%&a=%3Cb%3E": "/?x=%&a=<b>",
		"/?a=%253Cb%253E&x=%g1": "/?a=<b>&x=%g1", "/a+b%?c+d%": "/a+b%?c d%", "/%4": "/%4", "/%e4": "/\uFFFD", "/%+1": "/%+1", "": "",
	} {
		if got := decode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The kernel splits long arguments and long commands. The text of every part has to be seen.
func TestLongCommands(t *testing.T) {
	const head = "type=EXECVE msg=audit(1798192800.123:9): "
	for in, want := range map[string]string{
		`argc=3 a0="sh" a1="-c" a2_len=9000 a2[0]="curl x " a2[1]="| sh"`: "sh -c curl x | sh",
		`argc=3 a0="sh" a2[0]="b" a2[1]=20633A a1="-c"`:                   "sh -c b c:",
		`a10="k" a9="j"`: "j k",
		`a2[1]="tail"`:   "tail",
		`argc=0`:         "",
	} {
		ev, err := Auditd(head+in, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := ev.Fields["CommandLine"].(string); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
