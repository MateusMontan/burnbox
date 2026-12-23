package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/MateusMontan/burnbox/internal/format"
)

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

// frozenV2 abre a identidade e o payload do vetor v2.
func frozenV2(t *testing.T) (Identity, []byte) {
	t.Helper()
	var v recipientVector
	readJSON(t, recipientVectorFile, &v)
	id, err := ImportIdentity(v.Identity, []byte(v.Password))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return id, payload
}

// Chave pública, KeyID e código de conferência da identidade do vetor v2. Quem
// já publicou a sua chave depende de os três não mudarem.
func TestPinnedPublicKey(t *testing.T) {
	var want struct {
		PublicKey   string `json:"public_key"`
		KeyIDHex    string `json:"key_id_hex"`
		Fingerprint string `json:"fingerprint"`
	}
	readJSON(t, "../../testdata/public_key_v2.json", &want)
	id, payload := frozenV2(t)
	pk := id.PublicKey()

	if got := pk.String(); got != want.PublicKey {
		t.Errorf("chave pública mudou: %s", got)
	}
	if got := hex.EncodeToString(pk.KeyID()); got != want.KeyIDHex {
		t.Errorf("KeyID = %s, esperado %s", got, want.KeyIDHex)
	}
	if got := pk.Fingerprint(); got != want.Fingerprint {
		t.Errorf("fingerprint = %q, esperado %q", got, want.Fingerprint)
	}

	parsed, err := ParsePublicKey(want.PublicKey + "\n")
	if err != nil || parsed.Fingerprint() != want.Fingerprint {
		t.Errorf("a chave fixada não abre: %v", err)
	}
	if p, err := format.Parse(payload); err != nil || hex.EncodeToString(p.KeyID) != want.KeyIDHex {
		t.Errorf("o payload do vetor aponta para outra chave: %v", err)
	}
}

// Adulterações do vetor v2, com o erro que cada uma deve dar.
func TestRecipientNegativeCases(t *testing.T) {
	id, payload := frozenV2(t)
	other := identity(t)
	const header, encEnd = 18, 18 + 1120 // versão, flags, KeyID; depois o encapsulamento

	flip := func(i int) []byte {
		b := bytes.Clone(payload)
		b[i] ^= 1
		return b
	}
	set := func(i int, v byte) []byte {
		b := bytes.Clone(payload)
		b[i] = v
		return b
	}
	cases := []struct {
		name    string
		payload []byte
		id      Identity
		want    error
	}{
		{"vazio", nil, id, ErrInvalidPayload},
		{"só o cabeçalho", payload[:header], id, ErrInvalidPayload},
		{"sem texto cifrado", payload[:encEnd], id, ErrInvalidPayload},
		{"um byte a menos", payload[:len(payload)-1], id, ErrInvalidPayload},
		{"um byte a mais", append(bytes.Clone(payload), 0), id, ErrInvalidPayload},
		{"um bloco a mais", append(bytes.Clone(payload), make([]byte, 256)...), id, ErrDecrypt},
		{"versão 3", set(0, 0x03), id, ErrInvalidPayload},
		{"versão trocada para 1", set(0, 0x01), id, ErrInvalidPayload},
		{"flag de senha", set(1, 0x01), id, ErrInvalidPayload},
		{"flag desconhecida", set(1, 0x80), id, ErrInvalidPayload},
		{"KeyID adulterado", flip(2), id, ErrDecrypt},
		{"encapsulamento ML-KEM adulterado", flip(header), id, ErrDecrypt},
		{"encapsulamento X25519 adulterado", flip(encEnd - 1), id, ErrDecrypt},
		{"texto cifrado adulterado", flip(encEnd), id, ErrDecrypt},
		{"tag adulterada", flip(len(payload) - 1), id, ErrDecrypt},
		{"outra identidade", payload, other, ErrDecrypt},
	}
	for _, c := range cases {
		if plain, err := OpenWith(c.payload, c.id); !errors.Is(err, c.want) || plain != nil {
			t.Errorf("%s: %v, esperado %v", c.name, err, c.want)
		}
	}

	good := id.PublicKey().String()
	for name, s := range map[string]string{
		"vazia":                        "",
		"só o prefixo":                 publicPrefix,
		"sem prefixo":                  good[len(publicPrefix):],
		"prefixo de outra versão":      "burnbox-pk2:" + good[len(publicPrefix):],
		"base64 com padding":           good + "=",
		"base64 inválido":              publicPrefix + "!!!!",
		"truncada":                     good[:len(good)-4],
		"longa demais":                 good + "AAAA",
		"identidade no lugar da chave": identityPrefix + good[len(publicPrefix):],
	} {
		if _, err := ParsePublicKey(s); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("chave pública %s: %v", name, err)
		}
	}
}
