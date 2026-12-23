package main

import (
	"strings"
	"testing"
)

func TestCreateSendsCorrelationID(t *testing.T) {
	e := newEnv(t)
	r := e.run(opts{stdin: "segredo"}, "create", "--server", e.server.URL, "--correlation-id", "proposta-1042")
	if r.code != 0 {
		t.Fatal(r.errOut)
	}
	if sent := strings.Join(e.received, "\n"); !strings.Contains(sent, `"correlation_id":"proposta-1042"`) {
		t.Fatalf("enviado: %s", sent)
	}
	// Sem a opção, o campo nem vai (um servidor antigo recusaria campo desconhecido).
	e = newEnv(t)
	if r := e.run(opts{stdin: "segredo"}, "create", "--server", e.server.URL); r.code != 0 {
		t.Fatal(r.errOut)
	}
	if strings.Contains(strings.Join(e.received, "\n"), "correlation_id") {
		t.Fatal("não deveria enviar o campo")
	}
}
