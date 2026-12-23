package web

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func fake() fstest.MapFS {
	m := fstest.MapFS{}
	for name := range contentTypes {
		m[name] = &fstest.MapFile{Data: []byte("conteudo de " + name)}
	}
	return m
}

func TestLoadRequiresEveryFile(t *testing.T) {
	if _, ok := Load(fake()); !ok {
		t.Fatal("deveria carregar")
	}
	m := fake()
	delete(m, "burnbox.wasm")
	if _, ok := Load(m); ok {
		t.Fatal("sem o wasm a página deve ficar desativada")
	}
}

func TestServe(t *testing.T) {
	s, _ := Load(fake())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.Send)
	mux.HandleFunc("GET /s/{id}", s.Page)
	mux.HandleFunc("GET /web/{file}", s.Asset)

	get := func(path, enc string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Accept-Encoding", enc)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	w := get("/s/abc", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "index.html") {
		t.Fatalf("página: %d %q", w.Code, w.Body)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "'unsafe-inline'") || strings.Contains(csp, "'unsafe-eval'") {
		t.Fatalf("CSP fraca: %q", csp)
	}

	if w := get("/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "enviar.html") || w.Header().Get("Content-Security-Policy") != csp {
		t.Fatalf("envio: %d %q", w.Code, w.Body)
	}

	w = get("/web/burnbox.wasm", "gzip")
	if w.Header().Get("Content-Type") != "application/wasm" || w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("cabeçalhos: %v", w.Header())
	}
	zr, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(zr); string(b) != "conteudo de burnbox.wasm" {
		t.Fatalf("conteúdo: %q", b)
	}

	for _, p := range []string{"/web/index.html", "/web/enviar.html", "/web/nada", "/web/..%2Fweb.go"} {
		if w := get(p, ""); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}
