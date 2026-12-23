//go:build js && wasm

// Command burnbox-wasm é a parte criptográfica da página de leitura. Ele expõe
// ao JavaScript o MESMO código Go que a CLI usa (internal/link e internal/seal):
// a página não reimplementa nenhuma criptografia.
package main

import (
	"encoding/base64"
	"errors"
	"syscall/js"

	"github.com/MateusMontan/burnbox/internal/link"
	"github.com/MateusMontan/burnbox/internal/seal"
)

func main() {
	js.Global().Set("burnboxParse", js.FuncOf(parse))
	js.Global().Set("burnboxOpen", js.FuncOf(open))
	select {} // mantém as funções disponíveis
}

func fail(code string) any { return map[string]any{"error": code} }

// parse(href) -> {id} | {error}
func parse(_ js.Value, args []js.Value) any {
	if len(args) != 1 {
		return fail("link")
	}
	l, err := link.Parse(args[0].String())
	if err != nil {
		return fail("link")
	}
	return map[string]any{"id": l.ID}
}

// open(href, payloadBase64url, senha) -> {data: Uint8Array} | {error}
func open(_ js.Value, args []js.Value) any {
	if len(args) != 3 {
		return fail("invalid")
	}
	l, err := link.Parse(args[0].String())
	if err != nil {
		return fail("link")
	}
	payload, err := base64.RawURLEncoding.DecodeString(args[1].String())
	if err != nil {
		return fail("invalid")
	}
	password := []byte(args[2].String())
	defer clear(password)

	plain, err := seal.Open(payload, l.Key, password)
	switch {
	case errors.Is(err, seal.ErrPasswordRequired):
		return fail("password_required")
	case errors.Is(err, seal.ErrDecrypt):
		return fail("decrypt")
	case err != nil:
		return fail("invalid")
	}
	defer clear(plain)
	out := js.Global().Get("Uint8Array").New(len(plain))
	js.CopyBytesToJS(out, plain)
	return map[string]any{"data": out}
}
