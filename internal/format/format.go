// Package format define o layout binário do payload (versão 1) e valida o seu
// cabeçalho. NÃO contém criptografia: por isso pode ser importado tanto pelo
// servidor (que só valida a forma) quanto pelo cliente (que cifra e decifra).
//
// Layout (ver docs/CRYPTOGRAPHY.md §5):
//
//	[0]      versão (0x01)
//	[1]      flags  (bit 0 = há senha, e portanto salt)
//	[2..18)  salt   (somente se bit 0)
//	[...24)  nonce
//	[...]    ciphertext + tag (múltiplo de BlockSize + TagSize)
package format

import "errors"

const (
	// Version é a única versão do formato suportada.
	Version byte = 0x01

	// FlagPassword indica que a chave de cifragem também depende de uma senha.
	FlagPassword byte = 1 << 0

	knownFlags = FlagPassword

	SaltSize  = 16 // bytes, usado pelo Argon2id e como salt do HKDF
	NonceSize = 24 // bytes, XChaCha20-Poly1305
	TagSize   = 16 // bytes, Poly1305
	BlockSize = 256

	headerSize = 2

	// MaxPayload é o tamanho máximo absoluto de um payload (64 KiB).
	MaxPayload = 64 * 1024

	// MaxPlaintext é o maior texto claro que sempre cabe em MaxPayload,
	// mesmo com senha (que acrescenta o salt) e depois do padding.
	MaxPlaintext = (MaxPayload-headerSize-SaltSize-NonceSize-TagSize)/BlockSize*BlockSize - 1
)

// ErrInvalid é devolvido para qualquer payload malformado. A mensagem é
// genérica de propósito: ela não deve ajudar quem sonda o formato.
var ErrInvalid = errors.New("invalid payload")

// Parsed contém as partes de um payload. Os slices apontam para o buffer
// original (sem cópia).
type Parsed struct {
	Flags      byte
	Salt       []byte // nil se não houver senha
	Nonce      []byte
	Ciphertext []byte // inclui a tag de autenticação
}

// HasPassword informa se o payload exige senha.
func (p Parsed) HasPassword() bool { return p.Flags&FlagPassword != 0 }

// Parse valida a estrutura do payload e separa as partes. Não decifra nada.
func Parse(payload []byte) (Parsed, error) {
	if len(payload) < headerSize || len(payload) > MaxPayload {
		return Parsed{}, ErrInvalid
	}
	if payload[0] != Version {
		return Parsed{}, ErrInvalid
	}
	flags := payload[1]
	if flags&^knownFlags != 0 {
		return Parsed{}, ErrInvalid
	}

	rest := payload[headerSize:]
	var salt []byte
	if flags&FlagPassword != 0 {
		if len(rest) < SaltSize {
			return Parsed{}, ErrInvalid
		}
		salt, rest = rest[:SaltSize], rest[SaltSize:]
	}
	if len(rest) < NonceSize {
		return Parsed{}, ErrInvalid
	}
	nonce, ct := rest[:NonceSize], rest[NonceSize:]

	// O texto cifrado tem sempre pelo menos um bloco (o padding garante isso)
	// e é sempre múltiplo de BlockSize mais a tag.
	if len(ct) < TagSize+BlockSize || (len(ct)-TagSize)%BlockSize != 0 {
		return Parsed{}, ErrInvalid
	}
	return Parsed{Flags: flags, Salt: salt, Nonce: nonce, Ciphertext: ct}, nil
}

// Build monta um payload a partir das partes. Não valida o conteúdo.
func Build(flags byte, salt, nonce, ciphertext []byte) []byte {
	out := make([]byte, 0, headerSize+len(salt)+len(nonce)+len(ciphertext))
	out = append(out, Version, flags)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out
}

// PaddedLen devolve o tamanho do texto claro depois do padding: sempre pelo
// menos um byte a mais (o marcador 0x80), arredondado para múltiplo de BlockSize.
func PaddedLen(n int) int { return (n/BlockSize + 1) * BlockSize }
