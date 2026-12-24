package seal

import (
	"bytes"
	"errors"
	"testing"

	"github.com/MateusMontan/burnbox/internal/format"
)

// A mesma senha escrita de duas formas: "é" como um caractere só (NFC) e como
// "e" seguido do acento combinante (NFD).
var (
	composed   = []byte("segr\u00e9do-forte")
	decomposed = []byte("segre\u0301do-forte")
)

func TestPasswordUnicodeFormsAreEquivalent(t *testing.T) {
	for name, c := range map[string]struct{ create, open []byte }{
		"criada composta, digitada decomposta": {composed, decomposed},
		"criada decomposta, digitada composta": {decomposed, composed},
	} {
		password := bytes.Clone(c.create)
		payload, key, err := Seal([]byte("dado"), password)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		typed := bytes.Clone(c.open)
		got, err := Open(payload, key, typed)
		if err != nil || string(got) != "dado" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		// Os bytes de quem chamou não podem ser alterados nem apagados.
		if !bytes.Equal(password, c.create) || !bytes.Equal(typed, c.open) {
			t.Errorf("%s: a senha do chamador foi modificada", name)
		}
	}
}

// Segredos criados antes da normalização usaram os bytes como digitados.
func TestPasswordLegacyBytesStillOpen(t *testing.T) {
	key := seq(KeySize)
	nonce := bytes.Repeat([]byte{1}, format.NonceSize)
	salt := bytes.Repeat([]byte{2}, format.SaltSize)
	payload, err := seal([]byte("antigo"), key, decomposed, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(payload, key, decomposed)
	if err != nil || string(got) != "antigo" {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := Open(payload, key, []byte("outra senha")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("senha errada: %v", err)
	}
}

func TestIdentityPasswordUnicodeForms(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2][]byte{{composed, decomposed}, {decomposed, composed}} {
		file, err := id.Export(c[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ImportIdentity(file, c[1]); err != nil {
			t.Errorf("%q aberta com %q: %v", c[0], c[1], err)
		}
	}
}
