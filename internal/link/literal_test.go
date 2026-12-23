package link

import (
	"bytes"
	"testing"
)

// Links literais: quem já tem um link na mão precisa continuar abrindo, e
// outros clientes precisam montar exatamente isto. Não altere os valores.
func TestLiteralLinks(t *testing.T) {
	const id = "AAECAwQFBgcICQoLDA0ODw" // bytes 0..15
	key := make([]byte, 32)             // bytes 0..31
	for i := range key {
		key[i] = byte(i)
	}
	cases := []struct {
		name, server, link string
		key                []byte
	}{
		{"v1", "https://burnbox.example",
			"https://burnbox.example/s/AAECAwQFBgcICQoLDA0ODw#AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", key},
		{"v1 com prefixo", "https://burnbox.example/cofre",
			"https://burnbox.example/cofre/s/AAECAwQFBgcICQoLDA0ODw#AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", key},
		{"v2", "https://burnbox.example", "https://burnbox.example/s/AAECAwQFBgcICQoLDA0ODw", nil},
		{"v2 com prefixo", "http://localhost:8080/cofre", "http://localhost:8080/cofre/s/AAECAwQFBgcICQoLDA0ODw", nil},
	}
	for _, c := range cases {
		var got string
		var err error
		if c.key != nil {
			got, err = Build(mustURL(t, c.server), id, c.key)
		} else {
			got, err = BuildRecipient(mustURL(t, c.server), id)
		}
		if err != nil || got != c.link {
			t.Errorf("%s: montou %q (%v), esperado %q", c.name, got, err, c.link)
		}

		l, err := ParseAny(c.link)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if l.ID != id || l.Server.String() != c.server || !bytes.Equal(l.Key, c.key) || (l.Key == nil) != (c.key == nil) {
			t.Errorf("%s: interpretado como servidor=%q id=%q chave=%x", c.name, l.Server, l.ID, l.Key)
		}
		if _, err := Parse(c.link); (err == nil) != (c.key != nil) {
			t.Errorf("%s: Parse (que exige chave) devolveu %v", c.name, err)
		}
	}
}
