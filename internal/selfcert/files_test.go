package selfcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRenewedFilesAreUsed(t *testing.T) {
	cert, key := filepath.Join(t.TempDir(), "c.pem"), filepath.Join(t.TempDir(), "k.pem")
	at := time.Now()
	issue := func(serial int64) (c, k []byte) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: at.Add(time.Hour)}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		kb, _ := x509.MarshalPKCS8PrivateKey(priv)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	}
	put := func(p string, b []byte) {
		at = at.Add(time.Minute)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, at, at)
	}
	if _, err := OpenFiles(cert, key); err == nil {
		t.Fatal("missing files are accepted")
	}
	c1, k1 := issue(1)
	put(cert, c1)
	put(key, k1)
	f, err := OpenFiles(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	f.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	uses := func(c []byte) bool {
		p, err := f.Certificate(nil)
		b, _ := pem.Decode(c)
		return err == nil && bytes.Equal(p.Certificate[0], b.Bytes)
	}
	c2, k2 := issue(2)
	put(cert, c2) // the key follows a moment later
	if !uses(c1) {
		t.Error("half renewed files are used")
	}
	put(key, k2)
	if !uses(c2) {
		t.Error("renewed files are not used")
	}
	os.Remove(cert)
	if !uses(c2) {
		t.Error("the certificate is gone with its file")
	}
}
