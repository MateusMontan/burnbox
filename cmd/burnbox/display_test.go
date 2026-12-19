package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDisplaySafe(t *testing.T) {
	cases := []struct {
		name        string
		in          string
		want        string
		wantChanged bool
	}{
		{"texto comum", "olá, mundo! 日本語 🔐", "olá, mundo! 日本語 🔐", false},
		{"quebras de linha e tab", "a\nb\tc\r\nd", "a\nb\tc\r\nd", false},
		{"escape ANSI (limpar tela)", "x\x1b[2Jy", `x\u{001b}[2Jy`, true},
		{"OSC 52 (área de transferência)", "\x1b]52;c;ZXZpbA==\x07", `\u{001b}]52;c;ZXZpbA==\u{0007}`, true},
		{"\\r sozinho sobrescreve a linha", "senha-falsa\rSENHA", `senha-falsa\rSENHA`, true},
		{"byte nulo", "a\x00b", `a\u{0000}b`, true},
		{"controle C1 (U+009B = CSI)", "a\u009bb", `a\u{009b}b`, true},
		{"bidi override", "abc\u202edef", `abc\u{202e}def`, true},
		{"UTF-8 inválido", "a\xff\xfeb", `a\xff\xfeb`, true},
		{"U+FFFD legítimo", "\uFFFD", "\uFFFD", false},
		{"emoji com ZWJ preservado", "👨\u200d👩", "👨\u200d👩", false},
		{"vazio", "", "", false},
	}
	for _, c := range cases {
		got, changed := displaySafe([]byte(c.in))
		if string(got) != c.want || changed != c.wantChanged {
			t.Errorf("%s: got %q (changed=%v), esperado %q (changed=%v)", c.name, got, changed, c.want, c.wantChanged)
		}
		if strings.ContainsRune(string(got), 0x1b) {
			t.Errorf("%s: ainda contém ESC", c.name)
		}
	}
}

// Um segredo malicioso, mostrado num terminal, não pode injetar escapes.
func TestReadToTerminalEscapesControlCharacters(t *testing.T) {
	e := newEnv(t)
	evil := "ok\x1b]52;c;ZXZpbA==\x07fim"
	c := e.create(opts{stdin: evil})
	if c.code != 0 {
		t.Fatalf("create: %s", c.errOut)
	}
	lnk := strings.TrimSpace(c.out)

	var out, errOut bytes.Buffer
	a := &app{
		stdin: strings.NewReader(""), stdout: &out, stderr: &errOut, stdoutTTY: true,
		getenv: func(string) string { return "" },
		prompt: func(string) ([]byte, error) { return nil, nil },
	}
	if code := a.output(nil, "", false); code != 0 { // sanidade: saída vazia não quebra
		t.Fatalf("saída vazia: %d", code)
	}
	out.Reset()
	if code := a.run(t.Context(), []string{"read", lnk}); code != 0 {
		t.Fatalf("read: %s", errOut.String())
	}
	if bytes.ContainsRune(out.Bytes(), 0x1b) || bytes.ContainsRune(out.Bytes(), 0x07) {
		t.Fatalf("a saída para terminal contém caracteres de controle: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "caracteres de controle") {
		t.Fatalf("faltou o aviso: %q", errOut.String())
	}
}

// Redirecionado para arquivo ou pipe, os bytes devem sair EXATOS.
func TestReadToPipeKeepsExactBytes(t *testing.T) {
	e := newEnv(t)
	raw := "a\x1b[0mb\x00c"
	c := e.create(opts{stdin: raw})
	r := e.run(opts{}, "read", strings.TrimSpace(c.out))
	if r.code != 0 || r.out != raw {
		t.Fatalf("code=%d out=%q", r.code, r.out)
	}
}
