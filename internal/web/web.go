// Package web serve as páginas de envio (GET /) e de leitura (GET /s/{id}).
//
// O servidor só ENTREGA os arquivos: cifrar e decifrar acontece no navegador, por um
// WebAssembly compilado de internal/seal. Este pacote não importa criptografia
// de segredos (ver internal/archtest).
package web

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed static
var embedded embed.FS

// CSP da página: nada externo; wasm-unsafe-eval só permite compilar WebAssembly.
const policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; " +
	"connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

var contentTypes = map[string]string{
	"index.html":   "text/html; charset=utf-8",
	"enviar.html":  "text/html; charset=utf-8",
	"enviar.js":    "text/javascript; charset=utf-8",
	"app.css":      "text/css; charset=utf-8",
	"app.js":       "text/javascript; charset=utf-8",
	"wasm_exec.js": "text/javascript; charset=utf-8",
	"burnbox.wasm": "application/wasm",
}

type asset struct {
	raw, gz []byte
	ctype   string
}

// Site são os arquivos da página, já em memória.
type Site struct{ assets map[string]asset }

// Embedded carrega a página embutida no binário. ok é falso quando o
// WebAssembly não foi gerado (go run ./tools/buildweb).
func Embedded() (site *Site, ok bool) {
	sub, err := fs.Sub(embedded, "static")
	if err != nil {
		return nil, false
	}
	return Load(sub)
}

// Load lê todos os arquivos da página de fsys; falta de qualquer um desativa.
func Load(fsys fs.FS) (*Site, bool) {
	s := &Site{assets: map[string]asset{}}
	for name, ctype := range contentTypes {
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, false
		}
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, werr := zw.Write(raw)
		if cerr := zw.Close(); werr != nil || cerr != nil {
			return nil, false
		}
		s.assets[name] = asset{raw: raw, gz: buf.Bytes(), ctype: ctype}
	}
	return s, true
}

// Page serve o HTML. Nunca consome nada: abrir o link não gasta a leitura.
func (s *Site) Page(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, "index.html")
}

// Send serve a página de envio.
func (s *Site) Send(w http.ResponseWriter, r *http.Request) {
	s.serve(w, r, "enviar.html")
}

// Asset serve GET /web/{file}. As páginas HTML não saem por aqui.
func (s *Site) Asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if _, ok := s.assets[name]; !ok || strings.HasSuffix(name, ".html") {
		http.NotFound(w, r)
		return
	}
	s.serve(w, r, name)
}

func (s *Site) serve(w http.ResponseWriter, r *http.Request, name string) {
	a := s.assets[name]
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("Content-Security-Policy", policy)
	h.Set("Vary", "Accept-Encoding")
	body := a.raw
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		body = a.gz
	}
	_, _ = w.Write(body)
}
