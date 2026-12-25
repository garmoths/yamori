package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"

	"nazar/web"
)

// asset is one file of the interface, compressed once instead of for every visitor.
type asset struct {
	plain, small []byte
	kind, tag    string
}

var assets = sync.OnceValue(func() map[string]asset {
	out := map[string]asset{}
	err := fs.WalkDir(web.Files, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := web.Files.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		a := asset{plain: b, kind: mime.TypeByExtension(path.Ext(p)), tag: hex.EncodeToString(sum[:12])}
		var z bytes.Buffer
		gz, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
		gz.Write(b)
		gz.Close()
		if z.Len() < len(b)*9/10 { // pictures do not get smaller
			a.small = z.Bytes()
		}
		out[strings.TrimPrefix(p, "static")] = a
		return nil
	})
	if err != nil {
		panic(err) // the files are part of the program
	}
	out["/"] = out["/index.html"]
	return out
})

// static serves the interface. Browsers keep the files and only ask whether they changed.
func static(w http.ResponseWriter, r *http.Request) {
	a, ok := assets()[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	h, b, tag := w.Header(), a.plain, `"`+a.tag+`"`
	h.Set("Content-Type", a.kind)
	if a.small != nil {
		h.Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.Set("Content-Encoding", "gzip")
			b, tag = a.small, `"`+a.tag+`-gz"`
		}
	}
	h.Set("ETag", tag)
	if strings.Contains(r.Header.Get("If-None-Match"), tag) {
		h.Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}
