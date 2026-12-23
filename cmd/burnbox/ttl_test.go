package main

import (
	"strings"
	"testing"
	"time"
)

// lastBody devolve o que o servidor recebeu na última requisição.
func (e *env) lastBody() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.received[len(e.received)-1]
}

func TestTTLAcceptsDays(t *testing.T) {
	e := newEnv(t)
	for flag, want := range map[string]string{
		"7d":  `"ttl_seconds":604800`,
		"1d":  `"ttl_seconds":86400`,
		"90m": `"ttl_seconds":5400`,
	} {
		if r := e.create(opts{stdin: "x"}, "--ttl", flag); r.code != 0 {
			t.Fatalf("--ttl %s: código %d: %s", flag, r.code, r.errOut)
		}
		if body := e.lastBody(); !strings.Contains(body, want) {
			t.Errorf("--ttl %s: corpo sem %s: %s", flag, want, body)
		}
	}
	// 213504 dias estouraria time.Duration e viraria um valor pequeno.
	for _, bad := range []string{"d", "1.5d", "-1d", "7dias", "213504d"} {
		if r := e.create(opts{stdin: "x"}, "--ttl", bad); r.code != 2 {
			t.Errorf("--ttl %s: código %d, esperado 2", bad, r.code)
		}
	}
}

// Sem --ttl vale o padrão do servidor, que respeita o BURNBOX_MAX_TTL dele.
func TestCreateWithoutTTLUsesServerDefault(t *testing.T) {
	e := newEnvTTL(t, time.Hour)
	r := e.create(opts{stdin: "x"})
	if r.code != 0 {
		t.Fatalf("código %d: %s", r.code, r.errOut)
	}
	if body := e.lastBody(); strings.Contains(body, "ttl_seconds") {
		t.Errorf("sem --ttl não deveria enviar ttl_seconds: %s", body)
	}
}

// Um valor pedido pelo usuário nunca é trocado pelo padrão em silêncio.
func TestExplicitTTLIsStillRejected(t *testing.T) {
	e := newEnvTTL(t, time.Hour)
	for _, ttl := range []string{"24h", "0", "0d", "500ms", "-1h"} {
		if r := e.create(opts{stdin: "x"}, "--ttl", ttl); r.code != 1 {
			t.Errorf("--ttl %s: código %d, esperado 1 (%s)", ttl, r.code, r.errOut)
		}
	}
}
