package detect_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"yamori/internal/detect"
	"yamori/internal/parse"
	"yamori/internal/sigma"
	"yamori/rules"
)

func titles(t *testing.T, lines ...string) (out []string) {
	t.Helper()
	e, err := sigma.LoadFS(rules.Files)
	if err != nil {
		t.Fatal(err)
	}
	d, at := detect.New(e), time.Now().Add(-10*time.Minute)
	for i, l := range lines {
		ev, err := parse.Line("syslog", at.Add(time.Duration(i)*time.Second).Format("Jan _2 15:04:05")+" web1 sshd[1]: "+l, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range d.Process(ev) {
			if !slices.Contains(out, a.Title) {
				out = append(out, a.Title)
			}
		}
	}
	return out
}

// Repeats that syslog folded into one line count as often as they happened.
func TestFoldedRepeatsAreCounted(t *testing.T) {
	const failed, login = "Failed password for bob from 203.0.113.9 port 22 ssh2", "Accepted password for bob from 203.0.113.9 port 22 ssh2"
	got := titles(t, failed, "message repeated 9 times: [ "+failed+"]", login)
	if want := []string{"SSH Brute Force", "Successful SSH Login After Brute Force"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := titles(t, failed, "message repeated 8 times: [ "+failed+"]", login); got != nil {
		t.Errorf("nine failures: %q", got)
	}
}

// Someone with an IPv6 network can use another address for every attempt.
func TestAddressesOfOneNetworkCountTogether(t *testing.T) {
	var near, far []string
	for i := range 12 {
		near = append(near, fmt.Sprintf("Failed password for bob from 2001:db8:1:2::%x port 22 ssh2", i+1))
		far = append(far, fmt.Sprintf("Failed password for bob from 2001:db8:1:%x::1 port 22 ssh2", i+1))
	}
	if got := titles(t, near...); !slices.Equal(got, []string{"SSH Brute Force"}) {
		t.Errorf("one network: %q", got)
	}
	if got := titles(t, far...); got != nil {
		t.Errorf("twelve networks: %q", got)
	}
}
