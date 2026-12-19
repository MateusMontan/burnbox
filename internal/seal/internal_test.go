package seal

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/MateusMontan/burnbox/internal/format"
)

// Caminhos de erro da função determinística (nunca alcançados por Seal,
// que sempre gera tamanhos corretos, mas que precisam falhar fechado).
func TestSealRejectsBadInputs(t *testing.T) {
	key := bytes.Repeat([]byte{1}, KeySize)
	nonce := bytes.Repeat([]byte{2}, format.NonceSize)
	salt := bytes.Repeat([]byte{3}, format.SaltSize)

	if _, err := seal([]byte("x"), key[:16], nil, nil, nonce); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("chave curta: %v", err)
	}
	if _, err := seal([]byte("x"), key, nil, nil, nonce[:8]); err == nil {
		t.Error("nonce curto deveria falhar")
	}
	if _, err := seal([]byte("x"), key, []byte("pw"), salt[:4], nonce); err == nil {
		t.Error("salt curto com senha deveria falhar")
	}
	if _, err := seal(make([]byte, format.MaxPlaintext+1), key, nil, nil, nonce); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Errorf("texto grande: %v", err)
	}
}

// Um payload autenticado corretamente, mas com preenchimento inválido, deve
// falhar com ErrDecrypt (e não com um erro que revele o motivo).
func TestOpenRejectsInvalidPaddingAfterValidTag(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	nonce := bytes.Repeat([]byte{9}, format.NonceSize)
	encKey, err := deriveKey(key, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := chacha20poly1305.NewX(encKey)
	bad := make([]byte, format.BlockSize) // só zeros: sem o marcador 0x80
	payload := format.Build(0, nil, nonce, aead.Seal(nil, nonce, bad, aad(0)))
	if _, err := Open(payload, key, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("esperava ErrDecrypt, veio %v", err)
	}
}
