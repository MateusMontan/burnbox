package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/MateusMontan/burnbox/internal/format"
)

// Os vetores de teste são o CONTRATO entre linguagens (ADR-013): qualquer
// cliente (PHP, TypeScript...) precisa reproduzi-los byte a byte.
//
// Para regenerar (somente ao mudar o formato, o que exige nova versão):
//
//	go test ./internal/seal -run TestVectors -update
var update = flag.Bool("update", false, "regenera testdata/vectors.json")

type vectorFile struct {
	Description string           `json:"description"`
	Format      int              `json:"format_version"`
	Argon2id    argonParams      `json:"argon2id"`
	HKDFInfo    string           `json:"hkdf_info"`
	AAD         string           `json:"aad"`
	Positive    []positiveVector `json:"positive"`
	Negative    []negativeVector `json:"negative"`
}

type argonParams struct {
	Time       int `json:"time"`
	MemoryKiB  int `json:"memory_kib"`
	Threads    int `json:"threads"`
	OutputSize int `json:"output_bytes"`
}

type positiveVector struct {
	Name         string `json:"name"`
	KeyHex       string `json:"key_hex"`
	NonceHex     string `json:"nonce_hex"`
	SaltHex      string `json:"salt_hex,omitempty"`
	Password     string `json:"password,omitempty"`
	PlaintextHex string `json:"plaintext_hex"`
	PayloadB64   string `json:"payload_b64url"`
}

type negativeVector struct {
	Name       string `json:"name"`
	KeyHex     string `json:"key_hex"`
	Password   string `json:"password,omitempty"`
	PayloadB64 string `json:"payload_b64url"`
	Error      string `json:"expected_error"`
}

func vectorsPath() string { return filepath.Join("..", "..", "testdata", "vectors.json") }

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func errName(err error) string {
	switch {
	case errors.Is(err, ErrInvalidPayload):
		return "invalid_payload"
	case errors.Is(err, ErrPasswordRequired):
		return "password_required"
	case errors.Is(err, ErrDecrypt):
		return "decrypt_failed"
	case err == nil:
		return ""
	}
	return "other"
}

func generateVectors(t *testing.T) vectorFile {
	t.Helper()
	key := seq(KeySize)
	nonce := bytes.Repeat([]byte{0x24}, format.NonceSize)
	salt := bytes.Repeat([]byte{0x51}, format.SaltSize)

	type in struct {
		name     string
		plain    []byte
		password string
	}
	inputs := []in{
		{"empty", nil, ""},
		{"hello", []byte("hello"), ""},
		{"utf8", []byte("senha: pässwörd-日本語 🔐"), ""},
		{"255_bytes", seq(255), ""},
		{"256_bytes_next_block", seq(256), ""},
		{"with_password", []byte("segredo protegido"), "correct horse battery staple"},
		{"with_unicode_password", []byte("x"), "pässwörd-日本語"},
	}

	vf := vectorFile{
		Description: "Vetores de teste do formato v1 do burnbox. Em producao nonce, salt e chave sao sempre aleatorios; aqui sao fixos para que outras implementacoes possam reproduzir os bytes.",
		Format:      int(format.Version),
		Argon2id:    argonParams{argonTime, argonMemory, argonThreads, argonKeyLen},
		HKDFInfo:    hkdfInfo,
		AAD:         "\"burnbox/v1\" followed by the flags byte",
	}

	var withPw, without []byte
	for _, c := range inputs {
		var s []byte
		if c.password != "" {
			s = salt
		}
		p, err := seal(c.plain, key, []byte(c.password), s, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if c.password != "" && withPw == nil {
			withPw = p
		}
		if c.password == "" && without == nil {
			without = p
		}
		v := positiveVector{
			Name: c.name, KeyHex: hex.EncodeToString(key), NonceHex: hex.EncodeToString(nonce),
			Password: c.password, PlaintextHex: hex.EncodeToString(c.plain),
			PayloadB64: base64.RawURLEncoding.EncodeToString(p),
		}
		if c.password != "" {
			v.SaltHex = hex.EncodeToString(salt)
		}
		vf.Positive = append(vf.Positive, v)
	}

	mutate := func(src []byte, f func([]byte) []byte) []byte { return f(bytes.Clone(src)) }
	neg := func(name string, k []byte, pw string, payload []byte) {
		_, err := Open(payload, k, []byte(pw))
		if err == nil {
			t.Fatalf("vetor negativo %q foi aceito", name)
		}
		vf.Negative = append(vf.Negative, negativeVector{
			Name: name, KeyHex: hex.EncodeToString(k), Password: pw,
			PayloadB64: base64.RawURLEncoding.EncodeToString(payload), Error: errName(err),
		})
	}
	badKey := bytes.Clone(key)
	badKey[0] ^= 1

	neg("unknown_version", key, "", mutate(without, func(b []byte) []byte { b[0] = 0x02; return b }))
	neg("unknown_flag", key, "", mutate(without, func(b []byte) []byte { b[1] = 0x02; return b }))
	neg("too_short", key, "", []byte{1, 0, 0, 0, 0})
	neg("truncated_one_byte", key, "", without[:len(without)-1])
	neg("flipped_ciphertext_bit", key, "", mutate(without, func(b []byte) []byte { b[len(b)-1] ^= 1; return b }))
	neg("flipped_nonce_bit", key, "", mutate(without, func(b []byte) []byte { b[2] ^= 1; return b }))
	neg("wrong_key", badKey, "", without)
	neg("password_missing", key, "", withPw)
	neg("wrong_password", key, "not the password", withPw)
	return vf
}

func TestVectors(t *testing.T) {
	if *update {
		vf := generateVectors(t)
		out, err := json.MarshalIndent(vf, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(vectorsPath()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath(), append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("vetores regravados em %s", vectorsPath())
	}

	raw, err := os.ReadFile(vectorsPath())
	if err != nil {
		t.Fatalf("vetores ausentes (rode com -update): %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if vf.Format != int(format.Version) || vf.HKDFInfo != hkdfInfo {
		t.Fatal("vectors.json descreve outro formato")
	}

	// 1. O arquivo versionado deve ser exatamente o que o código produz hoje.
	fresh := generateVectors(t)
	if len(fresh.Positive) != len(vf.Positive) {
		t.Fatalf("quantidade de vetores positivos mudou")
	}
	for i, want := range vf.Positive {
		if fresh.Positive[i].PayloadB64 != want.PayloadB64 {
			t.Errorf("vetor %q: o formato mudou! Isto exige nova versao do formato (ADR-013)", want.Name)
		}
	}

	// 2. Cada vetor positivo abre e devolve o texto claro.
	for _, v := range vf.Positive {
		key, _ := hex.DecodeString(v.KeyHex)
		want, _ := hex.DecodeString(v.PlaintextHex)
		payload, err := base64.RawURLEncoding.DecodeString(v.PayloadB64)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		got, err := Open(payload, key, []byte(v.Password))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: Open falhou: %v", v.Name, err)
		}
	}

	// 3. Cada vetor negativo falha com o erro esperado.
	for _, v := range vf.Negative {
		key, _ := hex.DecodeString(v.KeyHex)
		payload, _ := base64.RawURLEncoding.DecodeString(v.PayloadB64)
		_, err := Open(payload, key, []byte(v.Password))
		if got := errName(err); got != v.Error {
			t.Errorf("%s: erro %q, esperado %q", v.Name, got, v.Error)
		}
	}
}
