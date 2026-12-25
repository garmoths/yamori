package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"

	"yamori/internal/build"
	"yamori/web"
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
		b = named(p, b)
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

// named writes the name of the product into a page.
func named(file string, b []byte) []byte {
	if path.Ext(file) != ".html" {
		return b
	}
	return bytes.ReplaceAll(b, []byte("{{name}}"), []byte(html.EscapeString(build.Name)))
}

// fromDisk serves the interface from a directory, for work on it.
func fromDisk(dir string) http.Handler {
	files := http.FileServerFS(os.DirFS(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		if path.Ext(name) != ".html" {
			w.Header().Set("Cache-Control", "no-cache")
			files.ServeHTTP(w, r)
			return
		}
		b, err := fs.ReadFile(os.DirFS(dir), name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(named(name, b))
	})
}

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
