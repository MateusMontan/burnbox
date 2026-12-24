package seal

// Modo destinatário (formato v2): o segredo é cifrado para a chave pública de
// quem vai ler, e o link não carrega chave nenhuma.
//
// A troca de chaves é o HPKE (RFC 9180) da biblioteca padrão com o KEM híbrido
// ML-KEM-768 + X25519 (X-Wing): o segredo continua protegido enquanto PELO MENOS
// UM dos dois algoritmos resistir. Nada é implementado aqui, só composto.

import (
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/MateusMontan/burnbox/internal/format"
)

const (
	publicPrefix   = "burnbox-pk1:"
	identityPrefix = "burnbox-sk1:"

	hpkeInfo    = "burnbox v2 recipient"
	keyIDLabel  = "burnbox key id v1"
	identityAAD = "burnbox identity v1"

	// MinIdentityPassword é o menor tamanho da senha que protege a identidade.
	MinIdentityPassword = 8
)

var (
	// ErrInvalidPublicKey indica uma chave pública malformada.
	ErrInvalidPublicKey = errors.New("seal: invalid public key")
	// ErrInvalidIdentity indica um arquivo de identidade malformado.
	ErrInvalidIdentity = errors.New("seal: invalid identity file")
	// ErrWeakPassword indica senha de identidade curta demais.
	ErrWeakPassword = errors.New("seal: identity password too short")

	encoding = base64.RawURLEncoding
)

func kem() hpke.KEM { return hpke.MLKEM768X25519() }

// PublicKey é a chave pública de um destinatário.
type PublicKey struct{ pk hpke.PublicKey }

// Identity é a chave privada de um destinatário.
type Identity struct{ sk hpke.PrivateKey }

// GenerateIdentity cria um par de chaves novo.
func GenerateIdentity() (Identity, error) {
	sk, err := kem().GenerateKey()
	if err != nil {
		return Identity{}, fmt.Errorf("seal: generate identity: %w", err)
	}
	return Identity{sk}, nil
}

// PublicKey devolve a chave pública correspondente.
func (i Identity) PublicKey() PublicKey { return PublicKey{i.sk.PublicKey()} }

// String codifica a chave pública para ser compartilhada.
func (p PublicKey) String() string { return publicPrefix + encoding.EncodeToString(p.pk.Bytes()) }

// KeyID identifica a chave; vai no payload e o servidor consegue vê-lo.
func (p PublicKey) KeyID() []byte {
	sum := sha256.Sum256(append([]byte(keyIDLabel), p.pk.Bytes()...))
	return sum[:format.KeyIDSize]
}

// Fingerprint é o KeyID em grupos de 4 hexadecimais, para conferir por voz.
func (p PublicKey) Fingerprint() string {
	h := hex.EncodeToString(p.KeyID())
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}

// ParsePublicKey lê uma chave pública no formato de String.
func ParsePublicKey(s string) (PublicKey, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(s), publicPrefix)
	if !ok {
		return PublicKey{}, ErrInvalidPublicKey
	}
	raw, err := encoding.DecodeString(body)
	if err != nil {
		return PublicKey{}, ErrInvalidPublicKey
	}
	pk, err := kem().NewPublicKey(raw)
	if err != nil {
		return PublicKey{}, ErrInvalidPublicKey
	}
	return PublicKey{pk}, nil
}

// SealTo cifra plaintext para o destinatário.
func SealTo(plaintext []byte, to PublicKey) ([]byte, error) {
	if len(plaintext) > format.MaxRecipientPlaintext {
		return nil, ErrPlaintextTooLarge
	}
	enc, sender, err := hpke.NewSender(to.pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(hpkeInfo))
	if err != nil {
		return nil, fmt.Errorf("seal: hpke: %w", err)
	}
	header := format.RecipientHeader(to.KeyID())
	padded := pad(plaintext)
	defer clear(padded)
	ct, err := sender.Seal(header, padded)
	if err != nil {
		return nil, fmt.Errorf("seal: hpke seal: %w", err)
	}
	out := append(header, enc...)
	return append(out, ct...), nil
}

// OpenWith decifra um payload v2 com a identidade do destinatário.
func OpenWith(payload []byte, id Identity) ([]byte, error) {
	p, err := format.Parse(payload)
	if err != nil || p.Version != format.VersionRecipient {
		return nil, ErrInvalidPayload
	}
	r, err := hpke.NewRecipient(p.Enc, id.sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(hpkeInfo))
	if err != nil {
		return nil, ErrDecrypt
	}
	padded, err := r.Open(format.RecipientHeader(p.KeyID), p.Ciphertext)
	if err != nil {
		return nil, ErrDecrypt
	}
	defer clear(padded)
	plain, err := unpad(padded)
	if err != nil {
		return nil, ErrDecrypt
	}
	return append([]byte(nil), plain...), nil
}

// Export serializa a identidade, cifrada com a senha (Argon2id +
// XChaCha20-Poly1305).
func (i Identity) Export(password []byte) (string, error) {
	password = normalizePassword(password)
	defer clear(password)
	if len(password) < MinIdentityPassword {
		return "", ErrWeakPassword
	}
	raw, err := i.sk.Bytes()
	if err != nil {
		return "", fmt.Errorf("seal: export identity: %w", err)
	}
	defer clear(raw)
	random := make([]byte, format.SaltSize+format.NonceSize)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("seal: generate salt: %w", err)
	}
	salt, nonce := random[:format.SaltSize], random[format.SaltSize:]
	key := argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", fmt.Errorf("seal: new cipher: %w", err)
	}
	out := aead.Seal(random, nonce, raw, []byte(identityAAD))
	return identityPrefix + encoding.EncodeToString(out), nil
}

// ImportIdentity abre uma identidade gravada por Export. Senha errada e arquivo
// adulterado devolvem o mesmo ErrDecrypt.
func ImportIdentity(s string, password []byte) (Identity, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(s), identityPrefix)
	if !ok {
		return Identity{}, ErrInvalidIdentity
	}
	data, err := encoding.DecodeString(body)
	if err != nil || len(data) < format.SaltSize+format.NonceSize+format.TagSize {
		return Identity{}, ErrInvalidIdentity
	}
	salt := data[:format.SaltSize]
	nonce := data[format.SaltSize : format.SaltSize+format.NonceSize]
	sealed := data[format.SaltSize+format.NonceSize:]
	raw, err := withPassword(password, func(password []byte) ([]byte, error) {
		key := argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
		defer clear(key)
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			return nil, fmt.Errorf("seal: new cipher: %w", err)
		}
		raw, err := aead.Open(nil, nonce, sealed, []byte(identityAAD))
		if err != nil {
			return nil, ErrDecrypt
		}
		return raw, nil
	})
	if err != nil {
		return Identity{}, err
	}
	defer clear(raw)
	sk, err := kem().NewPrivateKey(raw)
	if err != nil {
		return Identity{}, ErrInvalidIdentity
	}
	return Identity{sk}, nil
}
