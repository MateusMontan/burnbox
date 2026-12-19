package main

import (
	"bytes"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// displaySafe prepara um segredo para ser MOSTRADO num terminal.
//
// Quem cria o segredo controla os bytes. Sem este cuidado, um segredo malicioso
// poderia conter sequências de escape (ANSI/OSC) que apagam texto da tela,
// escrevem na área de transferência (OSC 52) ou fingem uma saída diferente, e
// caracteres bidirecionais que invertem a ordem do texto exibido.
//
// Caracteres de controle (exceto \n, \t e \r\n), bytes UTF-8 inválidos e
// controles bidirecionais viram \xNN / \u{NNNN}. Nada é perdido: o segredo já
// foi consumido, então o texto escapado ainda permite recuperar o conteúdo.
// Para os bytes exatos, use --out.
func displaySafe(b []byte) (out []byte, changed bool) {
	var sb bytes.Buffer
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&sb, "\\x%02x", b[i])
			changed = true
		case r == '\n' || r == '\t':
			sb.WriteByte(byte(r))
		case r == '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				sb.WriteByte('\r')
			} else {
				sb.WriteString(`\r`) // \r sozinho permitiria sobrescrever a linha
				changed = true
			}
		case unicode.IsControl(r) || isBidiControl(r):
			fmt.Fprintf(&sb, "\\u{%04x}", r)
			changed = true
		default:
			sb.Write(b[i : i+size])
		}
		i += size
	}
	return sb.Bytes(), changed
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}
