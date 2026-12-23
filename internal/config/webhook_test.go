package config

import (
	"strings"
	"testing"
)

func TestWebhookConfig(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name, url, secret, allowHTTP string
		ok                           bool
	}{
		{"desligado", "", "", "", true},
		{"https", "https://exemplo.test/hook", key, "", true},
		{"http em localhost", "http://127.0.0.1:9000/hook", key, "", true},
		{"http fora de localhost", "http://proposals-api:8000/hook", key, "", false},
		{"http liberado de propósito", "http://proposals-api:8000/hook", key, "true", true},
		{"sem segredo", "https://exemplo.test/hook", "", "", false},
		{"segredo curto", "https://exemplo.test/hook", "curto", "", false},
		{"segredo sem URL (só ref)", "", key, "", true},
		{"usuário e senha na URL", "https://u:p@exemplo.test/hook", key, "", false},
		{"outro esquema", "ftp://exemplo.test/hook", key, "true", false},
		{"sem host", "https:///hook", key, "", false},
		{"opção inválida", "https://exemplo.test/hook", key, "talvez", false},
	}
	for _, c := range cases {
		env := map[string]string{"BURNBOX_WEBHOOK_URL": c.url, "BURNBOX_WEBHOOK_SECRET": c.secret, "BURNBOX_WEBHOOK_ALLOW_HTTP": c.allowHTTP}
		cfg, err := FromEnv(func(k string) string { return env[k] })
		if (err == nil) != c.ok {
			t.Errorf("%s: erro = %v", c.name, err)
		}
		if err != nil && c.secret != "" && strings.Contains(err.Error(), c.secret) {
			t.Errorf("%s: o erro mostra o segredo", c.name)
		}
		if err == nil && (cfg.WebhookURL != c.url || cfg.WebhookSecret != c.secret) {
			t.Errorf("%s: %q", c.name, cfg.WebhookURL)
		}
	}
}
