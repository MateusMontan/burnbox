package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecipientFlow(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	env := map[string]string{"PW": "senha-de-teste", "BAD": "senha-errada"}
	mine, other := filepath.Join(dir, "eu.key"), filepath.Join(dir, "outra.key")
	for _, f := range []string{mine, other} {
		if r := e.run(opts{env: env}, "keygen", "--out", f, "--identity-password-env", "PW"); r.code != 0 {
			t.Fatal(r.errOut)
		}
	}
	if r := e.run(opts{env: env}, "keygen", "--out", mine, "--identity-password-env", "PW"); r.code == 0 {
		t.Fatal("keygen não pode sobrescrever")
	}

	const secret = "segredo-so-para-mim"
	sent := e.run(opts{stdin: secret}, "send", "--to", mine+".pub", "--server", e.server.URL)
	if sent.code != 0 {
		t.Fatal(sent.errOut)
	}
	lnk := strings.TrimSpace(sent.out)
	if strings.Contains(lnk, "#") {
		t.Fatal("o link não deveria ter chave")
	}

	// Nenhuma destas tentativas pode gastar a única leitura.
	for name, args := range map[string][]string{
		"sem identidade":   {"read", lnk},
		"senha errada":     {"read", "--identity", mine, "--identity-password-env", "BAD", lnk},
		"identidade outra": {"read", "--identity", other, "--identity-password-env", "PW", lnk},
	} {
		if r := e.run(opts{env: env}, args...); r.code == 0 || r.out != "" {
			t.Fatalf("%s: %d %q", name, r.code, r.out)
		}
	}
	got := e.run(opts{env: env}, "read", "--identity", mine, "--identity-password-env", "PW", lnk)
	if got.code != 0 || got.out != secret {
		t.Fatalf("%d %q %s", got.code, got.out, got.errOut)
	}
	if r := e.run(opts{env: env}, "read", "--identity", mine, "--identity-password-env", "PW", lnk); r.code == 0 {
		t.Fatal("segunda leitura deveria falhar")
	}

	private, _ := os.ReadFile(mine)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, seen := range e.received {
		if strings.Contains(seen, secret) || strings.Contains(seen, strings.TrimSpace(string(private))) {
			t.Fatal("o servidor viu dado que não devia")
		}
	}
}

func TestSendValidation(t *testing.T) {
	e := newEnv(t)
	for name, args := range map[string][]string{
		"sem --to":       {"send", "--server", e.server.URL},
		"chave inválida": {"send", "--to", "burnbox-pk1:abc", "--server", e.server.URL},
		"com senha":      {"send", "--to", "x", "--password-env", "PW", "--server", e.server.URL},
		"--to no create": {"create", "--to", "x", "--server", e.server.URL},
	} {
		if r := e.run(opts{stdin: "x"}, args...); r.code == 0 {
			t.Errorf("%s deveria falhar", name)
		}
	}
}

func TestLinkWithoutKeyOnOrdinarySecret(t *testing.T) {
	e := newEnv(t)
	lnk := strings.TrimSpace(e.create(opts{stdin: "dados"}).out)
	bare, _, _ := strings.Cut(lnk, "#")
	if r := e.run(opts{}, "read", bare); r.code == 0 {
		t.Fatal("sem chave deveria falhar")
	}
	if r := e.run(opts{}, "read", lnk); r.code != 0 || r.out != "dados" {
		t.Fatal("a leitura não podia ter sido gasta:", r.errOut)
	}
}
