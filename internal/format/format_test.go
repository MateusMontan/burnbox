package format

import (
	"bytes"
	"testing"
)

func valid(flags byte) []byte {
	var salt []byte
	if flags&FlagPassword != 0 {
		salt = make([]byte, SaltSize)
	}
	return Build(flags, salt, make([]byte, NonceSize), make([]byte, BlockSize+TagSize))
}

func TestParseValid(t *testing.T) {
	for _, flags := range []byte{0, FlagPassword} {
		p, err := Parse(valid(flags))
		if err != nil {
			t.Fatalf("flags=%d: %v", flags, err)
		}
		if p.HasPassword() != (flags != 0) || len(p.Nonce) != NonceSize || len(p.Ciphertext) != BlockSize+TagSize {
			t.Fatalf("flags=%d: partes erradas", flags)
		}
		if (flags != 0) != (len(p.Salt) == SaltSize) {
			t.Fatalf("flags=%d: salt inconsistente", flags)
		}
	}
}

func TestParseRejects(t *testing.T) {
	good := valid(0)
	mk := func(f func([]byte) []byte) []byte { return f(bytes.Clone(good)) }
	cases := map[string][]byte{
		"vazio":             nil,
		"só versão":         {Version},
		"versão 2":          mk(func(b []byte) []byte { b[0] = 2; return b }),
		"flag desconhecida": mk(func(b []byte) []byte { b[1] = 0x02; return b }),
		"sem bloco":         good[:headerSize+NonceSize+TagSize],
		"fora do bloco":     good[:len(good)-1],
		"bloco extra solto": append(bytes.Clone(good), 0),
		"grande demais":     make([]byte, MaxPayload+1),
		"senha sem salt":    {Version, FlagPassword, 1, 2, 3},
	}
	for name, in := range cases {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: deveria ser rejeitado", name)
		}
	}
}

func TestMaxPlaintextAlwaysFits(t *testing.T) {
	// Pior caso: com senha (salt) e texto no limite.
	ct := PaddedLen(MaxPlaintext) + TagSize
	total := headerSize + SaltSize + NonceSize + ct
	if total > MaxPayload {
		t.Fatalf("payload máximo (%d) excede MaxPayload (%d)", total, MaxPayload)
	}
}

func TestPaddedLen(t *testing.T) {
	for in, want := range map[int]int{0: 256, 1: 256, 255: 256, 256: 512, 511: 512, 512: 768} {
		if got := PaddedLen(in); got != want {
			t.Errorf("PaddedLen(%d) = %d, esperado %d", in, got, want)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(valid(0))
	f.Add(valid(FlagPassword))
	// Um payload v2 bem-formado: cabeçalho, id da chave, enc e um bloco cifrado.
	f.Add(append(RecipientHeader(make([]byte, KeyIDSize)), make([]byte, EncSize+BlockSize+TagSize)...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		// Se aceitou (v1 ou v2), remontar deve dar exatamente a mesma entrada.
		var rebuilt []byte
		if p.Version == VersionRecipient {
			rebuilt = append(RecipientHeader(p.KeyID), p.Enc...)
			rebuilt = append(rebuilt, p.Ciphertext...)
		} else {
			rebuilt = Build(p.Flags, p.Salt, p.Nonce, p.Ciphertext)
		}
		if !bytes.Equal(rebuilt, data) {
			t.Fatalf("Parse/Build não são inversos para %x", data)
		}
	})
}
