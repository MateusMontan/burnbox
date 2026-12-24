package seal

import (
	"bytes"

	"golang.org/x/text/unicode/norm"
)

// normalizePassword devolve uma CÓPIA da senha em Unicode NFC. Assim, "é"
// digitado como um caractere ou como "e" + acento gera a mesma chave.
// Quem chama pode apagar o resultado sem tocar nos bytes originais.
func normalizePassword(password []byte) []byte {
	return norm.NFC.Append(nil, password...)
}

// withPassword chama open com a senha normalizada. Se falhar e os bytes
// digitados forem diferentes, tenta também como digitados: segredos e
// identidades criados antes da normalização usaram os bytes originais.
func withPassword[T any](password []byte, open func([]byte) (T, error)) (T, error) {
	normalized := normalizePassword(password)
	defer clear(normalized)
	out, err := open(normalized)
	if err != nil && !bytes.Equal(normalized, password) {
		return open(password)
	}
	return out, err
}
