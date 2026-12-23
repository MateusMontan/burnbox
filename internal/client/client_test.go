package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func serverReturning(t *testing.T, status int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := New(u, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Um servidor desonesto não pode mandar sequências de escape para o terminal do usuário.
func TestErrorTextFromServerIsSanitized(t *testing.T) {
	evil := `{"title":"\u001b[2J\u001b]52;c;ZXZpbA==\u0007Oops","detail":"a\u202eb\u0000c` + strings.Repeat("x", 5000) + `"}`
	c := serverReturning(t, 500, evil)
	_, _, err := c.Consume(context.Background(), strings.Repeat("A", 22))
	if err == nil {
		t.Fatal("esperava erro")
	}
	msg := err.Error()
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\u202e"} {
		if strings.Contains(msg, bad) {
			t.Errorf("a mensagem contém o caractere de controle %q", bad)
		}
	}
	if len(msg) > 600 {
		t.Errorf("a mensagem não foi limitada (%d bytes)", len(msg))
	}
}

func TestErrorHandlesNonJSONBody(t *testing.T) {
	c := serverReturning(t, 502, "<html>bad gateway</html>")
	_, err := c.Meta(context.Background(), strings.Repeat("A", 22))
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("got %v", err)
	}
}

func TestBadSuccessBodyIsAnError(t *testing.T) {
	c := serverReturning(t, 200, "isto não é json")
	if _, _, err := c.Consume(context.Background(), strings.Repeat("A", 22)); err == nil {
		t.Fatal("deveria falhar")
	}
	c = serverReturning(t, 200, `{"payload":"@@@","views_remaining":0}`)
	if _, _, err := c.Consume(context.Background(), strings.Repeat("A", 22)); err == nil {
		t.Fatal("payload inválido deveria falhar")
	}
}

func TestNetworkErrorDoesNotLeakURL(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1") // porta fechada
	c, _ := New(u, "", nil)
	id := strings.Repeat("S", 22)
	_, _, err := c.Consume(context.Background(), id)
	if err == nil || strings.Contains(err.Error(), id) {
		t.Fatalf("erro ausente ou contém o id: %v", err)
	}
}

func TestNewRejectsInsecureServer(t *testing.T) {
	for _, s := range []string{"http://example.com", "ftp://x.example", "https://user:pw@x.example", ""} {
		u, _ := url.Parse(s)
		if _, err := New(u, "", nil); err == nil {
			t.Errorf("%q deveria ser recusado", s)
		}
	}
}

func TestTokenOnlySentOnCreate(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization"))
		w.WriteHeader(404)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c, _ := New(u, "segredo-token", nil)
	_, _ = c.Create(context.Background(), CreateParams{Payload: []byte("x"), MaxViews: 1})
	_, _ = c.Meta(context.Background(), strings.Repeat("A", 22))
	_, _, _ = c.Consume(context.Background(), strings.Repeat("A", 22))
	if len(seen) != 3 || !strings.Contains(seen[0], "auth=Bearer segredo-token") {
		t.Fatalf("create deveria enviar o token: %q", seen)
	}
	for _, s := range seen[1:] {
		if strings.Contains(s, "segredo-token") {
			t.Errorf("o token vazou para outra rota: %q", s)
		}
	}
}

func TestUntrustedCertificateIsExplained(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c, err := New(u, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("S", 22)
	_, err = c.Meta(context.Background(), id)
	if err == nil || !strings.Contains(err.Error(), "certificado") || strings.Contains(err.Error(), id) {
		t.Fatalf("got %v", err)
	}
}
