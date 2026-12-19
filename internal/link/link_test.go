package link

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestNewIDIsValidAndUnique(t *testing.T) {
	a, err := NewID()
	if err != nil || !ValidID(a) {
		t.Fatalf("id inválido: %q %v", a, err)
	}
	b, _ := NewID()
	if a == b {
		t.Fatal("ids repetidos")
	}
}

func TestBuildParseRoundTrip(t *testing.T) {
	id, _ := NewID()
	key := bytes.Repeat([]byte{0x5A}, keyBytes)
	for _, base := range []string{"https://burnbox.example", "https://burnbox.example/app", "http://localhost:8080", "http://127.0.0.1:8080/"} {
		raw, err := Build(mustURL(t, base), id, key)
		if err != nil {
			t.Fatalf("%s: %v", base, err)
		}
		got, err := Parse(raw)
		if err != nil {
			t.Fatalf("%s: Parse(%q): %v", base, raw, err)
		}
		if got.ID != id || !bytes.Equal(got.Key, key) {
			t.Fatalf("%s: ida e volta falhou", base)
		}
		if got.Server.Host != mustURL(t, base).Host {
			t.Fatalf("%s: host perdido", base)
		}
	}
}

func TestParseRejects(t *testing.T) {
	id, _ := NewID()
	key := strings.Repeat("A", 43)
	cases := map[string]string{
		"http fora de localhost": "http://burnbox.example/s/" + id + "#" + key,
		"credenciais na url":     "https://user:pw@burnbox.example/s/" + id + "#" + key,
		"sem fragmento":          "https://burnbox.example/s/" + id,
		"chave curta":            "https://burnbox.example/s/" + id + "#AAAA",
		"chave não base64":       "https://burnbox.example/s/" + id + "#" + strings.Repeat("!", 43),
		"id curto":               "https://burnbox.example/s/abc#" + key,
		"sem /s/":                "https://burnbox.example/x/" + id + "#" + key,
		"com query":              "https://burnbox.example/s/" + id + "?a=b#" + key,
		"esquema ftp":            "ftp://burnbox.example/s/" + id + "#" + key,
		"vazio":                  "",
		"sem host":               "https:///s/" + id + "#" + key,
	}
	for name, raw := range cases {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: deveria ser rejeitado", name)
		}
	}
}

func TestErrorDoesNotEchoLink(t *testing.T) {
	secret := "SEGREDO-NO-LINK"
	_, err := Parse("https://burnbox.example/s/xx#" + secret)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("erro ausente ou vazando o link: %v", err)
	}
}

func TestBuildRejectsBadInput(t *testing.T) {
	id, _ := NewID()
	if _, err := Build(mustURL(t, "https://x.example"), "curto", make([]byte, 32)); err == nil {
		t.Error("id inválido aceito")
	}
	if _, err := Build(mustURL(t, "https://x.example"), id, make([]byte, 5)); err == nil {
		t.Error("chave curta aceita")
	}
	if _, err := Build(mustURL(t, "http://burnbox.example"), id, make([]byte, 32)); err == nil {
		t.Error("http fora de localhost aceito")
	}
}

func TestValidID(t *testing.T) {
	for _, bad := range []string{"", "abc", strings.Repeat("A", 21), strings.Repeat("A", 23), strings.Repeat("!", 22)} {
		if ValidID(bad) {
			t.Errorf("%q não deveria ser válido", bad)
		}
	}
}
