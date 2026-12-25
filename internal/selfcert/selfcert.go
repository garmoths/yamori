// Package selfcert makes the certificate of a server that has none from a public authority.
package selfcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"yamori/internal/build"
)

const (
	valid = 397 * 24 * time.Hour // browsers refuse longer ones
	renew = 30 * 24 * time.Hour
)

// Keeper renews the certificate by itself. The key stays the same for good, because agents and
// terminals recognize the server by it.
type Keeper struct {
	key  *ecdsa.PrivateKey
	mu   sync.Mutex
	cert *tls.Certificate
	now  func() time.Time
}

// Open reads the key from dir or creates it there.
func Open(dir string) (*Keeper, error) {
	path := filepath.Join(dir, "tls.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = create(dir, path); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New(path + " holds no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New(path + " holds another kind of key")
	}
	return &Keeper{key: key, now: time.Now}, nil
}

func create(dir, path string) ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return nil, err
	}
	return b, os.Rename(path+".tmp", path)
}

// Pin is the key in the form that curl and Yamori compare.
func (k *Keeper) Pin() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&k.key.PublicKey)
	return pin(der), err
}

func pin(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// PinOf returns the pin of any certificate.
func PinOf(c *x509.Certificate) string { return pin(c.RawSubjectPublicKeyInfo) }

// Certificate suits tls.Config.GetCertificate.
func (k *Keeper) Certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cert != nil && k.now().Add(renew).Before(k.cert.Leaf.NotAfter) {
		return k.cert, nil
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	name, _ := os.Hostname()
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: build.Name}, NotBefore: k.now().Add(-time.Hour), NotAfter: k.now().Add(valid),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: []string{"localhost"}}
	if name != "" && len(name) < 64 {
		c.DNSNames = append(c.DNSNames, name)
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
			c.IPAddresses = append(c.IPAddresses, n.IP)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.key.PublicKey, k.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	k.cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k.key, Leaf: leaf}
	return k.cert, nil
}
