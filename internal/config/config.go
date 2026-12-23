// Package config lê e valida a configuração do servidor a partir de variáveis
// de ambiente (docs/API.md, "Limites configuráveis").
//
// Mensagens de erro citam o NOME da variável, nunca o seu valor (o token da API
// é um segredo).
package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MateusMontan/burnbox/internal/format"
	"github.com/MateusMontan/burnbox/internal/link"
)

const (
	minTokenLen         = 16
	minWebhookSecretLen = 32
)

// Config é a configuração do servidor.
type Config struct {
	Addr           string
	DBPath         string
	APIToken       string // vazio = criação aberta
	MaxPayload     int    // bytes, payload decodificado
	MaxTTL         time.Duration
	RatePerMin     int // por IP; 0 desliga
	MaxTotalBytes  int64
	TrustedProxies []netip.Prefix
	TLSCert        string
	TLSKey         string
	Web            bool // páginas de envio e leitura
	// WebhookURL vazia = webhooks desligados. WebhookSecret assina os avisos e
	// deriva o ref. WebhookAllowHTTP libera http fora de localhost.
	WebhookURL       string
	WebhookSecret    string
	WebhookAllowHTTP bool
}

// MinTTL é o menor TTL aceito por segredo.
const MinTTL = 60 * time.Second

// FromEnv monta a configuração. getenv costuma ser os.Getenv (injetável em testes).
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Addr:          str(getenv, "BURNBOX_ADDR", ":8080"),
		DBPath:        str(getenv, "BURNBOX_DB", "burnbox.db"),
		APIToken:      getenv("BURNBOX_API_TOKEN"),
		MaxPayload:    format.MaxPayload,
		MaxTTL:        7 * 24 * time.Hour,
		RatePerMin:    30,
		MaxTotalBytes: 1 << 30,
		TLSCert:       getenv("BURNBOX_TLS_CERT"),
		TLSKey:        getenv("BURNBOX_TLS_KEY"),
		Web:           true,
		WebhookURL:    getenv("BURNBOX_WEBHOOK_URL"),
		WebhookSecret: getenv("BURNBOX_WEBHOOK_SECRET"),
	}

	var err error
	if v := getenv("BURNBOX_WEB"); v != "" {
		if c.Web, err = strconv.ParseBool(v); err != nil {
			return Config{}, fmt.Errorf("config: BURNBOX_WEB deve ser true ou false")
		}
	}
	if v := getenv("BURNBOX_WEBHOOK_ALLOW_HTTP"); v != "" {
		if c.WebhookAllowHTTP, err = strconv.ParseBool(v); err != nil {
			return Config{}, fmt.Errorf("config: BURNBOX_WEBHOOK_ALLOW_HTTP deve ser true ou false")
		}
	}
	if c.MaxPayload, err = integer(getenv, "BURNBOX_MAX_PAYLOAD", c.MaxPayload); err != nil {
		return Config{}, err
	}
	ttl, err := integer(getenv, "BURNBOX_MAX_TTL", int(c.MaxTTL/time.Second))
	if err != nil {
		return Config{}, err
	}
	c.MaxTTL = time.Duration(ttl) * time.Second
	if c.RatePerMin, err = integer(getenv, "BURNBOX_RATE_PER_MIN", c.RatePerMin); err != nil {
		return Config{}, err
	}
	total, err := integer(getenv, "BURNBOX_MAX_TOTAL_BYTES", int(c.MaxTotalBytes))
	if err != nil {
		return Config{}, err
	}
	c.MaxTotalBytes = int64(total)

	if raw := strings.TrimSpace(getenv("BURNBOX_TRUSTED_PROXIES")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			p, err := parsePrefix(strings.TrimSpace(item))
			if err != nil {
				return Config{}, fmt.Errorf("config: BURNBOX_TRUSTED_PROXIES: entrada inválida (use IP ou CIDR)")
			}
			c.TrustedProxies = append(c.TrustedProxies, p)
		}
	}

	return c, c.validate()
}

func (c Config) validate() error {
	switch {
	case c.MaxPayload < format.MinPayload || c.MaxPayload > format.MaxPayload:
		return fmt.Errorf("config: BURNBOX_MAX_PAYLOAD deve estar entre %d e %d", format.MinPayload, format.MaxPayload)
	case c.MaxTTL < MinTTL || c.MaxTTL > 30*24*time.Hour:
		return fmt.Errorf("config: BURNBOX_MAX_TTL deve estar entre %d e %d segundos", int(MinTTL.Seconds()), 30*24*3600)
	case c.RatePerMin < 0:
		return fmt.Errorf("config: BURNBOX_RATE_PER_MIN não pode ser negativo")
	case c.MaxTotalBytes < 0:
		return fmt.Errorf("config: BURNBOX_MAX_TOTAL_BYTES não pode ser negativo")
	case c.APIToken != "" && len(c.APIToken) < minTokenLen:
		return fmt.Errorf("config: BURNBOX_API_TOKEN deve ter pelo menos %d caracteres", minTokenLen)
	case (c.TLSCert == "") != (c.TLSKey == ""):
		return fmt.Errorf("config: BURNBOX_TLS_CERT e BURNBOX_TLS_KEY devem ser definidos juntos")
	case c.WebhookSecret != "" && len(c.WebhookSecret) < minWebhookSecretLen:
		return fmt.Errorf("config: BURNBOX_WEBHOOK_SECRET deve ter pelo menos %d caracteres", minWebhookSecretLen)
	}
	return c.validateWebhookURL()
}

func (c Config) validateWebhookURL() error {
	if c.WebhookURL == "" {
		return nil
	}
	if c.WebhookSecret == "" {
		return fmt.Errorf("config: BURNBOX_WEBHOOK_URL exige BURNBOX_WEBHOOK_SECRET")
	}
	u, err := url.Parse(c.WebhookURL)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("config: BURNBOX_WEBHOOK_URL inválida")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (c.WebhookAllowHTTP || link.IsLoopback(u.Hostname())):
	default:
		return fmt.Errorf("config: BURNBOX_WEBHOOK_URL deve usar https (http só em localhost, ou com BURNBOX_WEBHOOK_ALLOW_HTTP=true)")
	}
	return nil
}

func str(getenv func(string) string, key, def string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return def
}

func integer(getenv func(string) string, key string, def int) (int, error) {
	v := getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("config: %s deve ser um número inteiro", key)
	}
	return n, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}
