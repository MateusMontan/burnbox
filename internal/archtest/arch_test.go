// Package archtest verifica as regras de arquitetura que protegem a garantia
// central do projeto: o SERVIDOR é incapaz de decifrar segredos porque o código
// de criptografia simplesmente não está nele.
package archtest

import (
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/MateusMontan/burnbox"

// Pacotes que formam o servidor (inclui as dependências dos seus testes).
var serverPkgs = []string{
	module + "/cmd/burnboxd",
	module + "/internal/api",
	module + "/internal/store",
	module + "/internal/config",
	module + "/internal/ratelimit",
	module + "/internal/web",
	module + "/internal/webhook",
}

// O que o servidor jamais pode conter, direta ou indiretamente.
var forbidden = []string{
	module + "/internal/seal",
	"golang.org/x/crypto/chacha20poly1305",
	"golang.org/x/crypto/argon2",
}

func TestServerCannotDecrypt(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("o comando go não está no PATH: %v", err)
	}
	for _, pkg := range serverPkgs {
		out, err := exec.Command(goBin, "list", "-deps", "-test", "-f", "{{.ImportPath}}", pkg).CombinedOutput()
		if err != nil {
			t.Fatalf("go list %s: %v\n%s", pkg, err, out)
		}
		deps := strings.Fields(string(out))
		for _, f := range forbidden {
			for _, d := range deps {
				if d == f {
					t.Errorf("%s depende de %s: o servidor não pode conter criptografia de segredos", pkg, f)
				}
			}
		}
	}
}
