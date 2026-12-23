package config

import (
	"strings"
	"testing"
	"time"

	"github.com/MateusMontan/burnbox/internal/format"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := FromEnv(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.DBPath != "burnbox.db" || c.MaxPayload != 65536 ||
		c.MaxTTL != 7*24*time.Hour || c.RatePerMin != 30 || c.MaxTotalBytes != 1<<30 || c.APIToken != "" {
		t.Fatalf("padrões inesperados: %+v", c)
	}
}

func TestOverrides(t *testing.T) {
	c, err := FromEnv(env(map[string]string{
		"BURNBOX_ADDR": "127.0.0.1:9000", "BURNBOX_MAX_TTL": "3600", "BURNBOX_RATE_PER_MIN": "0",
		"BURNBOX_TRUSTED_PROXIES": "10.0.0.0/8, 192.168.1.5", "BURNBOX_API_TOKEN": strings.Repeat("x", 20),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:9000" || c.MaxTTL != time.Hour || c.RatePerMin != 0 || len(c.TrustedProxies) != 2 {
		t.Fatalf("%+v", c)
	}
	if !c.TrustedProxies[1].IsSingleIP() {
		t.Fatal("IP simples deveria virar /32")
	}
}

func TestInvalid(t *testing.T) {
	bad := map[string]map[string]string{
		"payload pequeno":                   {"BURNBOX_MAX_PAYLOAD": "10"},
		"payload sem lugar para um segredo": {"BURNBOX_MAX_PAYLOAD": "297"},
		"payload enorme":                    {"BURNBOX_MAX_PAYLOAD": "99999999"},
		"ttl curto":                         {"BURNBOX_MAX_TTL": "5"},
		"ttl longo":                         {"BURNBOX_MAX_TTL": "99999999"},
		"não é número":                      {"BURNBOX_RATE_PER_MIN": "muitos"},
		"taxa negativa":                     {"BURNBOX_RATE_PER_MIN": "-1"},
		"token curto":                       {"BURNBOX_API_TOKEN": "curto"},
		"proxy inválido":                    {"BURNBOX_TRUSTED_PROXIES": "banana"},
		"tls só com cert":                   {"BURNBOX_TLS_CERT": "a.pem"},
		"tls só com chave":                  {"BURNBOX_TLS_KEY": "a.key"},
		"cota negativa":                     {"BURNBOX_MAX_TOTAL_BYTES": "-5"},
	}
	for name, m := range bad {
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: deveria falhar", name)
		}
	}
}

// 298 bytes é o menor payload que existe (v1 sem senha, segredo de até 255
// bytes): versão, flags, nonce (24), um bloco (256) e tag (16).
func TestSmallestMaxPayload(t *testing.T) {
	c, err := FromEnv(env(map[string]string{"BURNBOX_MAX_PAYLOAD": "298"}))
	if err != nil || c.MaxPayload != 298 {
		t.Fatalf("298 deveria ser aceito: %v", err)
	}
	smallest := format.Build(0, nil, make([]byte, format.NonceSize), make([]byte, format.BlockSize+format.TagSize))
	if _, err := format.Parse(smallest); err != nil || len(smallest) != 298 {
		t.Fatalf("menor payload: %d bytes, %v", len(smallest), err)
	}
}

func TestErrorsDoNotLeakToken(t *testing.T) {
	_, err := FromEnv(env(map[string]string{"BURNBOX_API_TOKEN": "tok-secreto"}))
	if err == nil || strings.Contains(err.Error(), "tok-secreto") {
		t.Fatalf("erro ausente ou vazando o token: %v", err)
	}
}

func TestWebToggle(t *testing.T) {
	for value, want := range map[string]bool{"": true, "true": true, "false": false, "0": false} {
		c, err := FromEnv(func(k string) string {
			if k == "BURNBOX_WEB" {
				return value
			}
			return ""
		})
		if err != nil || c.Web != want {
			t.Errorf("BURNBOX_WEB=%q: web=%v err=%v", value, c.Web, err)
		}
	}
	if _, err := FromEnv(func(k string) string {
		if k == "BURNBOX_WEB" {
			return "talvez"
		}
		return ""
	}); err == nil {
		t.Error("valor inválido deveria falhar")
	}
}
