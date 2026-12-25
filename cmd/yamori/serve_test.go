package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"yamori/internal/auth"
	"yamori/internal/store"
)

func certificate(t *testing.T, dir string) (cert, key string, pool *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "yamori test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, pool = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem"), x509.NewCertPool()
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool.AppendCertsFromPEM(pemCert)
	write(t, cert, string(pemCert))
	write(t, key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})))
	return
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 250 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

// One real server: TLS, rule reload on SIGHUP, a broken rule file, and a clean stop.
func TestServeWithTLSAndReload(t *testing.T) {
	dir := t.TempDir()
	cert, key, pool := certificate(t, dir)
	rules, data := filepath.Join(dir, "rules"), filepath.Join(dir, "data")
	if err := os.Mkdir(rules, 0o700); err != nil {
		t.Fatal(err)
	}
	rule := func(title string) string {
		return fmt.Sprintf("title: %s\nid: r\nlevel: high\nlogsource: {service: sshd}\ndetection: {s: {outcome: failure}, condition: s}\n", title)
	}
	write(t, filepath.Join(rules, "r.yml"), rule("First"))

	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	token := auth.NewToken("")
	if err := st.AddToken(context.Background(), "test", auth.HashToken(token)); err != nil {
		t.Fatal(err)
	}
	st.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	done := make(chan error, 1)
	go func() {
		done <- listen(options{addr: addr, data: data, rules: rules, cert: cert, key: key, retention: time.Hour, queue: 100})
	}()

	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	send := func(ip string) bool {
		line := time.Now().Format("Jan _2 15:04:05") + " h sshd[1]: Failed password for root from " + ip + " port 5 ssh2\n"
		req, _ := http.NewRequest("POST", "https://"+addr+"/api/v1/ingest?format=syslog", strings.NewReader(line))
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := c.Do(req)
		if err != nil {
			return false
		}
		res.Body.Close()
		if res.Header.Get("Strict-Transport-Security") == "" {
			t.Error("no HSTS header over TLS")
		}
		return res.StatusCode == http.StatusAccepted
	}
	eventually(t, "server start", func() bool { return send("192.0.2.1") })
	if res, err := http.Get("http://" + addr + "/"); err == nil {
		if res.Body.Close(); res.StatusCode != http.StatusBadRequest {
			t.Errorf("plain HTTP answered %s", res.Status)
		}
	}

	hup := func() {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	write(t, filepath.Join(rules, "r.yml"), "title: Broken\ndetection: [")
	hup()
	if !send("192.0.2.2") {
		t.Error("the server stopped accepting events after a broken rule file")
	}
	write(t, filepath.Join(rules, "r.yml"), rule("Second"))
	hup()
	if !send("192.0.2.3") {
		t.Error("the server stopped accepting events after a reload")
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
	if st, err = store.Open(data); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	as, err := st.Alerts(context.Background(), store.AlertQuery{From: time.Now().Add(-time.Hour), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range as {
		for _, v := range a.Entity {
			if strings.HasPrefix(v, "192.0.2.") {
				got[v] = a.Title
			}
		}
	}
	if got["192.0.2.1"] != "First" || got["192.0.2.2"] != "First" || got["192.0.2.3"] != "Second" {
		t.Errorf("alerts by address: %v", got)
	}
}

func TestRefusesPlainHTTPBeyondThisMachine(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", ":0", "192.0.2.1:0"} {
		if err := listen(options{addr: addr, data: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "TLS") {
			t.Errorf("%s: %v", addr, err)
		}
	}
}
