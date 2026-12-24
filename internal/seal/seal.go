// Package seal cifra e decifra segredos no formato v1 (docs/CRYPTOGRAPHY.md).
//
// Este pacote NÃO implementa nenhum algoritmo: ele apenas COMPÕE primitivas de
// bibliotecas auditadas (crypto/hkdf, x/crypto/argon2,
// x/crypto/chacha20poly1305). É a parte mais sensível do projeto: erros de
// composição (nonce repetido, campo não autenticado, chaves sem separação de
// domínio) são a causa mais comum de falhas reais.
//
// REGRA DE ARQUITETURA: este pacote só pode ser importado por quem envia ou
// lê segredos (cliente e CLI). internal/api e internal/store NÃO podem
// importá-lo: o servidor deve ser incapaz de decifrar.
package seal

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/MateusMontan/burnbox/internal/format"
)

const (
	// KeySize é o tamanho da chave do link (K), em bytes.
	KeySize = 32

	// Parâmetros do Argon2id (v1): RFC 9106, segunda opção recomendada.
	// Fazem parte do formato: mudá-los quebra payloads existentes.
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB = 64 MiB
	argonThreads = 4
	argonKeyLen  = 32

	hkdfInfo  = "burnbox v1 enc"
	aadPrefix = "burnbox/v1"
)

// Erros devolvidos. Wrong key, wrong password e dado adulterado produzem o
// MESMO erro (ErrDecrypt) para não criar um oráculo.
var (
	ErrPlaintextTooLarge = errors.New("seal: plaintext too large")
	ErrInvalidKey        = errors.New("seal: invalid key")
	ErrInvalidPayload    = errors.New("seal: invalid payload")
	ErrPasswordRequired  = errors.New("seal: password required")
	ErrDecrypt           = errors.New("seal: decryption failed")
)

// Seal cifra plaintext. Gera uma chave nova K e a devolve junto do payload;
// K deve ir apenas no fragmento do link, nunca para o servidor.
// Se password não for vazia, ela se torna um segundo fator; é normalizada em
// Unicode NFC antes de derivar a chave.
func Seal(plaintext, password []byte) (payload, key []byte, err error) {
	key = make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, fmt.Errorf("seal: generate key: %w", err)
	}
	nonce := make([]byte, format.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("seal: generate nonce: %w", err)
	}
	var salt []byte
	if len(password) > 0 {
		salt = make([]byte, format.SaltSize)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, fmt.Errorf("seal: generate salt: %w", err)
		}
	}
	normalized := normalizePassword(password)
	defer clear(normalized)
	payload, err = seal(plaintext, key, normalized, salt, nonce)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return payload, key, nil
}

// seal é a versão determinística (nonce e salt fornecidos). É NÃO exportada de
// propósito: em produção o nonce tem de ser sempre aleatório. Os testes e os
// vetores de teste a usam. Usa os bytes da senha como recebidos: quem
// normaliza é Seal.
func seal(plaintext, key, password, salt, nonce []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(plaintext) > format.MaxPlaintext {
		return nil, ErrPlaintextTooLarge
	}
	if len(nonce) != format.NonceSize {
		return nil, errors.New("seal: bad nonce size")
	}

	var flags byte
	if len(password) > 0 {
		if len(salt) != format.SaltSize {
			return nil, errors.New("seal: bad salt size")
		}
		flags |= format.FlagPassword
	} else {
		salt = nil
	}

	encKey, err := deriveKey(key, password, salt)
	if err != nil {
		return nil, err
	}
	defer clear(encKey)

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		return nil, fmt.Errorf("seal: new cipher: %w", err)
	}

	padded := pad(plaintext)
	defer clear(padded)

	ct := aead.Seal(nil, nonce, padded, aad(flags))
	return format.Build(flags, salt, nonce, ct), nil
}

// Open decifra um payload com a chave K do link (e a senha, se houver).
// Devolve ErrDecrypt tanto para chave errada quanto para dado adulterado.
func Open(payload, key, password []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	p, err := format.Parse(payload)
	if err != nil || p.Version != format.Version {
		return nil, ErrInvalidPayload
	}
	if p.HasPassword() && len(password) == 0 {
		return nil, ErrPasswordRequired
	}
	pw := password
	if !p.HasPassword() {
		pw = nil // senha informada sem necessidade: ignorada
	}

	return withPassword(pw, func(pw []byte) ([]byte, error) {
		return open(p, key, pw)
	})
}

// open decifra com exatamente os bytes de senha recebidos.
func open(p format.Parsed, key, password []byte) ([]byte, error) {
	encKey, err := deriveKey(key, password, p.Salt)
	if err != nil {
		return nil, err
	}
	defer clear(encKey)

	aead, err := chacha20poly1305.NewX(encKey)
	if err != nil {
		return nil, fmt.Errorf("seal: new cipher: %w", err)
	}
	padded, err := aead.Open(nil, p.Nonce, p.Ciphertext, aad(p.Flags))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer clear(padded)

	plain, err := unpad(padded)
	if err != nil {
		return nil, ErrDecrypt
	}
	// Cópia: padded é apagado ao retornar.
	return append([]byte(nil), plain...), nil
}

// deriveKey calcula a chave de cifragem:
//
//	sem senha: HKDF-SHA256(IKM = K,            salt = nil,  info)
//	com senha: HKDF-SHA256(IKM = K ‖ pwKey,    salt = salt, info)
//	           pwKey = Argon2id(senha, salt)
//
// O rótulo "info" faz a separação de domínio: K nunca é usada diretamente.
func deriveKey(key, password, salt []byte) ([]byte, error) {
	ikm := key
	if len(password) > 0 {
		pw := argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
		ikm = make([]byte, 0, len(key)+len(pw))
		ikm = append(ikm, key...)
		ikm = append(ikm, pw...)
		clear(pw)
		defer clear(ikm)
	}
	out, err := hkdf.Key(sha256.New, ikm, salt, hkdfInfo, KeySize)
	if err != nil {
		return nil, fmt.Errorf("seal: hkdf: %w", err)
	}
	return out, nil
}

// aad devolve os dados associados autenticados: "burnbox/v1" + byte de flags.
func aad(flags byte) []byte {
	out := make([]byte, 0, len(aadPrefix)+1)
	out = append(out, aadPrefix...)
	return append(out, flags)
}

// pad aplica o padding ISO/IEC 7816-4: 0x80 seguido de zeros até múltiplo de BlockSize.
func pad(p []byte) []byte {
	out := make([]byte, format.PaddedLen(len(p)))
	copy(out, p)
	out[len(p)] = 0x80
	return out
}

// unpad remove o padding. Só é chamada depois de a autenticação ter passado.
func unpad(p []byte) ([]byte, error) {
	i := len(p) - 1
	for i >= 0 && p[i] == 0 {
		i--
	}
	if i < 0 || p[i] != 0x80 {
		return nil, errors.New("seal: bad padding")
	}
	return p[:i], nil
}
