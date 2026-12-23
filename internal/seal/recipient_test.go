package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/MateusMontan/burnbox/internal/format"
)

func identity(t *testing.T) Identity {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRecipientRoundTripAndSizes(t *testing.T) {
	id := identity(t)
	pk, err := ParsePublicKey(id.PublicKey().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 255, 256, format.MaxRecipientPlaintext} {
		plain := bytes.Repeat([]byte{'a'}, n)
		payload, err := SealTo(plain, pk)
		if err != nil {
			t.Fatal(n, err)
		}
		p, err := format.Parse(payload)
		if err != nil || len(p.Enc) != format.EncSize || len(payload) > format.MaxPayload {
			t.Fatalf("%d: formato %v len=%d", n, err, len(payload))
		}
		got, err := OpenWith(payload, id)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatal(n, err)
		}
	}
	if _, err := SealTo(make([]byte, format.MaxRecipientPlaintext+1), pk); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatal("deveria recusar segredo grande demais:", err)
	}
}

func TestRecipientRejectsWrongKeyAndTampering(t *testing.T) {
	id, other := identity(t), identity(t)
	payload, err := SealTo([]byte("x"), id.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWith(payload, other); !errors.Is(err, ErrDecrypt) {
		t.Fatal("outra identidade:", err)
	}
	for i := range payload {
		bad := bytes.Clone(payload)
		bad[i] ^= 1
		if _, err := OpenWith(bad, id); err == nil {
			t.Fatalf("byte %d adulterado foi aceito", i)
		}
	}
	for _, n := range []int{0, 2, 18, 1138, len(payload) - 1} {
		if _, err := OpenWith(payload[:n], id); err == nil {
			t.Fatalf("truncado em %d foi aceito", n)
		}
	}
	// As versões não se confundem.
	if _, err := Open(payload, make([]byte, KeySize), nil); !errors.Is(err, ErrInvalidPayload) {
		t.Fatal("v1 abriu payload v2:", err)
	}
	v1, _, _ := Seal([]byte("x"), nil)
	if _, err := OpenWith(v1, id); !errors.Is(err, ErrInvalidPayload) {
		t.Fatal("v2 abriu payload v1:", err)
	}
}

func TestIdentityExportImport(t *testing.T) {
	id := identity(t)
	if _, err := id.Export([]byte("curta")); !errors.Is(err, ErrWeakPassword) {
		t.Fatal(err)
	}
	file, err := id.Export([]byte("senha-de-teste"))
	if err != nil {
		t.Fatal(err)
	}
	back, err := ImportIdentity(file, []byte("senha-de-teste"))
	if err != nil || back.PublicKey().String() != id.PublicKey().String() {
		t.Fatal(err)
	}
	if _, err := ImportIdentity(file, []byte("outra-senha")); !errors.Is(err, ErrDecrypt) {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "lixo", identityPrefix + "AAAA"} {
		if _, err := ImportIdentity(bad, []byte("senha-de-teste")); !errors.Is(err, ErrInvalidIdentity) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

type recipientVector struct {
	Identity  string `json:"identity"`
	Password  string `json:"password"`
	Plaintext string `json:"plaintext"`
	Payload   string `json:"payload"`
}

const recipientVectorFile = "../../testdata/vectors_v2.json"

// O vetor congela o formato v2: uma versão futura tem de continuar abrindo-o.
// Para gerar de novo (só ao criar um formato novo): BURNBOX_WRITE_VECTORS=1.
func TestRecipientVector(t *testing.T) {
	if os.Getenv("BURNBOX_WRITE_VECTORS") == "1" {
		id := identity(t)
		v := recipientVector{Password: "senha-do-vetor", Plaintext: "vetor burnbox v2"}
		v.Identity, _ = id.Export([]byte(v.Password))
		payload, err := SealTo([]byte(v.Plaintext), id.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		v.Payload = base64.RawURLEncoding.EncodeToString(payload)
		out, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(recipientVectorFile, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(recipientVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var v recipientVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	id, err := ImportIdentity(v.Identity, []byte(v.Password))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenWith(payload, id)
	if err != nil || string(got) != v.Plaintext {
		t.Fatalf("%q %v", got, err)
	}
}
