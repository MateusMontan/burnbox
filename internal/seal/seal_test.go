package seal

import (
	"bytes"
	"errors"
	"testing"

	"github.com/MateusMontan/burnbox/internal/format"
)

// fixture determinística (só para testes; em produção nonce/salt são aleatórios).
func fixture(t *testing.T, plaintext, password []byte) (payload, key []byte) {
	t.Helper()
	key = bytes.Repeat([]byte{0x11}, KeySize)
	nonce := bytes.Repeat([]byte{0x22}, format.NonceSize)
	var salt []byte
	if len(password) > 0 {
		salt = bytes.Repeat([]byte{0x33}, format.SaltSize)
	}
	payload, err := seal(plaintext, key, password, salt, nonce)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return payload, key
}

func TestRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 254, 255, 256, 257, 1000, format.MaxPlaintext}
	for _, n := range sizes {
		plain := bytes.Repeat([]byte{0xAB}, n)
		payload, key, err := Seal(plain, nil)
		if err != nil {
			t.Fatalf("Seal(%d): %v", n, err)
		}
		if len(payload) > format.MaxPayload {
			t.Fatalf("payload de %d bytes excede o máximo", len(payload))
		}
		got, err := Open(payload, key, nil)
		if err != nil {
			t.Fatalf("Open(%d): %v", n, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("ida e volta falhou para %d bytes", n)
		}
	}
}

func TestRoundTripWithPassword(t *testing.T) {
	// Argon2id usa 64 MiB: poucos tamanhos bastam.
	for _, n := range []int{0, 256, format.MaxPlaintext} {
		plain := bytes.Repeat([]byte{0xCD}, n)
		payload, key, err := Seal(plain, []byte("correct horse"))
		if err != nil {
			t.Fatalf("Seal(%d): %v", n, err)
		}
		if len(payload) > format.MaxPayload {
			t.Fatalf("payload com senha de %d bytes excede o máximo", len(payload))
		}
		got, err := Open(payload, key, []byte("correct horse"))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("ida e volta com senha falhou para %d bytes: %v", n, err)
		}
	}
}

func TestPayloadLengthIsBucketed(t *testing.T) {
	a, _ := fixture(t, nil, nil)
	b, _ := fixture(t, bytes.Repeat([]byte{1}, 255), nil)
	c, _ := fixture(t, bytes.Repeat([]byte{1}, 256), nil)
	if len(a) != len(b) {
		t.Errorf("0 e 255 bytes deveriam ter o mesmo tamanho: %d vs %d", len(a), len(b))
	}
	if len(c) != len(a)+format.BlockSize {
		t.Errorf("256 bytes deveria ocupar um bloco a mais: %d vs %d", len(c), len(a))
	}
}

func TestSealIsRandomized(t *testing.T) {
	p1, k1, _ := Seal([]byte("same"), nil)
	p2, k2, _ := Seal([]byte("same"), nil)
	if bytes.Equal(p1, p2) {
		t.Error("dois Seal do mesmo texto geraram payloads idênticos (nonce repetido?)")
	}
	if bytes.Equal(k1, k2) {
		t.Error("duas chaves idênticas")
	}
}

func TestOpenRejectsEveryTamperedByte(t *testing.T) {
	payload, key := fixture(t, []byte("segredo"), nil)
	for i := range payload {
		mut := bytes.Clone(payload)
		mut[i] ^= 0x01
		if got, err := Open(mut, key, nil); err == nil {
			t.Fatalf("byte %d adulterado foi aceito (devolveu %q)", i, got)
		}
	}
}

func TestOpenRejectsTruncatedAndExtended(t *testing.T) {
	payload, key := fixture(t, []byte("segredo"), nil)
	for n := 0; n < len(payload); n++ {
		if _, err := Open(payload[:n], key, nil); err == nil {
			t.Fatalf("payload truncado em %d bytes foi aceito", n)
		}
	}
	if _, err := Open(append(bytes.Clone(payload), 0), key, nil); err == nil {
		t.Fatal("payload com byte extra foi aceito")
	}
}

func TestWrongKey(t *testing.T) {
	payload, key := fixture(t, []byte("segredo"), nil)
	key[0] ^= 1
	if _, err := Open(payload, key, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("chave errada: got %v, want ErrDecrypt", err)
	}
}

func TestInvalidKeyLength(t *testing.T) {
	payload, _ := fixture(t, []byte("x"), nil)
	if _, err := Open(payload, []byte("curta"), nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("got %v, want ErrInvalidKey", err)
	}
}

func TestPasswordRequiredAndWrong(t *testing.T) {
	payload, key := fixture(t, []byte("segredo"), []byte("senha"))

	if _, err := Open(payload, key, nil); !errors.Is(err, ErrPasswordRequired) {
		t.Errorf("sem senha: got %v, want ErrPasswordRequired", err)
	}
	if _, err := Open(payload, key, []byte("outra")); !errors.Is(err, ErrDecrypt) {
		t.Errorf("senha errada: got %v, want ErrDecrypt", err)
	}
	got, err := Open(payload, key, []byte("senha"))
	if err != nil || string(got) != "segredo" {
		t.Errorf("senha certa: got %q, %v", got, err)
	}
}

func TestPasswordWithoutNeedIsIgnored(t *testing.T) {
	payload, key := fixture(t, []byte("segredo"), nil)
	got, err := Open(payload, key, []byte("desnecessária"))
	if err != nil || string(got) != "segredo" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPasswordAndKeyAreBothNeeded(t *testing.T) {
	// A mesma senha com outra K, e a mesma K com outra senha, não decifram.
	payload, key := fixture(t, []byte("segredo"), []byte("senha"))
	bad := bytes.Clone(key)
	bad[5] ^= 1
	if _, err := Open(payload, bad, []byte("senha")); !errors.Is(err, ErrDecrypt) {
		t.Errorf("K errada com senha certa: got %v", err)
	}
}

func TestPlaintextTooLarge(t *testing.T) {
	_, _, err := Seal(make([]byte, format.MaxPlaintext+1), nil)
	if !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatalf("got %v, want ErrPlaintextTooLarge", err)
	}
}

func TestOpenGarbage(t *testing.T) {
	key := make([]byte, KeySize)
	for _, in := range [][]byte{nil, {}, {0x01}, {0x01, 0x00}, bytes.Repeat([]byte{0xFF}, 400)} {
		if _, err := Open(in, key, nil); !errors.Is(err, ErrInvalidPayload) {
			t.Errorf("Open(%x...): got %v, want ErrInvalidPayload", in[:min(len(in), 4)], err)
		}
	}
}

func TestAADBindsFlags(t *testing.T) {
	// Se um atacante religa a flag de senha, o AAD muda e a decifragem falha.
	payload, key := fixture(t, []byte("segredo"), nil)
	mut := bytes.Clone(payload)
	mut[1] = format.FlagPassword
	if _, err := Open(mut, key, []byte("x")); err == nil {
		t.Fatal("troca de flags aceita")
	}
}

func TestPadUnpad(t *testing.T) {
	for _, n := range []int{0, 1, 255, 256, 257, 511, 512} {
		in := bytes.Repeat([]byte{0x80, 0x00, 0x7F}, n)[:n] // conteúdo com 0x80 e zeros
		padded := pad(in)
		if len(padded)%format.BlockSize != 0 || len(padded) <= len(in) {
			t.Fatalf("padding de %d bytes mal formado (%d)", n, len(padded))
		}
		out, err := unpad(padded)
		if err != nil || !bytes.Equal(out, in) {
			t.Fatalf("unpad(pad(x)) != x para n=%d: %v", n, err)
		}
	}
	for _, bad := range [][]byte{nil, {}, {0, 0, 0}, {1, 2, 3}} {
		if _, err := unpad(bad); err == nil {
			t.Errorf("unpad(%v) deveria falhar", bad)
		}
	}
}

func TestErrorsNeverLeakSecrets(t *testing.T) {
	plain := []byte("MUITO-SECRETO-123")
	payload, key := fixture(t, plain, []byte("senha-secreta"))
	key2 := bytes.Clone(key)
	key2[0] ^= 1
	_, err := Open(payload, key2, []byte("senha-secreta"))
	if err == nil {
		t.Fatal("esperava erro")
	}
	msg := err.Error()
	for _, s := range [][]byte{plain, []byte("senha-secreta"), key} {
		if bytes.Contains([]byte(msg), s) {
			t.Fatalf("mensagem de erro vaza dado sensível: %q", msg)
		}
	}
}

func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{7}, KeySize)
	nonce := bytes.Repeat([]byte{9}, format.NonceSize)
	valid, err := seal([]byte("segredo"), key, nil, nil, nonce)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{format.Version, 0})
	f.Add([]byte{format.Version, format.FlagPassword})
	f.Fuzz(func(t *testing.T, data []byte) {
		plain, err := Open(data, key, nil) // não pode entrar em pânico
		if err == nil && !bytes.Equal(data, valid) {
			// só o payload legítimo pode abrir; qualquer outra coisa é uma falha de autenticação
			t.Fatalf("payload inventado aceito: %x -> %q", data, plain)
		}
	})
}
