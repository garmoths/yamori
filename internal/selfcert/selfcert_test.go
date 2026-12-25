package selfcert

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKeyStaysWhenCertificateIsRenewed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	k, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := k.Pin()
	if err != nil {
		t.Fatal(err)
	}
	first, err := k.Certificate(nil)
	if err != nil || PinOf(first.Leaf) != pin {
		t.Fatalf("%v", err)
	}
	if again, _ := k.Certificate(nil); again != first {
		t.Error("a new certificate for every connection")
	}
	k.now = func() time.Time { return time.Now().Add(valid - renew + time.Hour) }
	second, err := k.Certificate(nil)
	if err != nil || second == first || !second.Leaf.NotAfter.After(first.Leaf.NotAfter) || PinOf(second.Leaf) != pin {
		t.Errorf("not renewed: %v", err)
	}
	k, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := k.Pin(); p != pin {
		t.Error("the key changed after a restart")
	}
	if info, _ := os.Stat(filepath.Join(dir, "tls.key")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	os.WriteFile(filepath.Join(dir, "tls.key"), []byte("broken"), 0o600)
	if _, err := Open(dir); err == nil { // silently making another key would lock every agent out
		t.Error("a damaged key was accepted")
	}
}
