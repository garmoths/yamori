package selfcert

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// recheck is how often the files are looked at.
const recheck = 10 * time.Second

// Files serves a certificate from two files and notices when they are renewed.
type Files struct {
	cert, key string
	mu        sync.Mutex
	pair      *tls.Certificate
	seen      [2]time.Time
	next      time.Time
	now       func() time.Time
}

// OpenFiles reads the certificate for the first time.
func OpenFiles(cert, key string) (*Files, error) {
	f := &Files{cert: cert, key: key, now: time.Now}
	f.seen = f.times()
	pair, err := tls.LoadX509KeyPair(cert, key)
	f.pair, f.next = &pair, f.now().Add(recheck)
	return f, err
}

func (f *Files) times() (t [2]time.Time) {
	for i, p := range []string{f.cert, f.key} {
		if info, err := os.Stat(p); err == nil {
			t[i] = info.ModTime()
		}
	}
	return t
}

// Certificate suits tls.Config.GetCertificate. While the new files are not valid, for example
// because only one of them has been replaced so far, the old certificate stays in use.
func (f *Files) Certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.now().Before(f.next) {
		return f.pair, nil
	}
	f.next = f.now().Add(recheck)
	t := f.times()
	if t == f.seen {
		return f.pair, nil
	}
	f.seen = t
	pair, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		slog.Error("the renewed certificate cannot be used, the old one stays", "err", err)
		return f.pair, nil
	}
	f.pair = &pair
	slog.Info("renewed certificate loaded", "file", f.cert)
	return f.pair, nil
}
