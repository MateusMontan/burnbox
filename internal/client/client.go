// Package client fala com a API REST do burnbox. Não faz criptografia: recebe
// e devolve payloads já cifrados (internal/seal cuida disso, do lado do chamador).
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/MateusMontan/burnbox/internal/link"
)

const (
	requestTimeout = 20 * time.Second
	maxResponse    = 256 << 10 // 256 KiB; o maior payload codificado tem ~88 KiB
)

var b64 = base64.RawURLEncoding

// Client é um cliente da API v1.
type Client struct {
	server *url.URL
	token  string
	http   *http.Client
}

// APIError é um erro devolvido pelo servidor (RFC 9457).
type APIError struct {
	Status int
	Title  string
	Detail string
}

func (e *APIError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("servidor respondeu %d (%s): %s", e.Status, e.Title, e.Detail)
	}
	return fmt.Sprintf("servidor respondeu %d (%s)", e.Status, e.Title)
}

const maxErrText = 200

// cleanText remove caracteres de controle e limita o tamanho de um texto vindo
// do servidor antes de ele chegar ao terminal do usuário.
func cleanText(s string) string {
	out := make([]rune, 0, min(len(s), maxErrText))
	for _, r := range s {
		if len(out) >= maxErrText {
			break
		}
		if unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// IsNotFound informa se o erro é "inexistente, expirado ou já consumido".
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// New cria um cliente. server deve ser https (ou http em localhost). token é
// opcional (só a criação o usa). httpClient pode ser nil.
func New(server *url.URL, token string, httpClient *http.Client) (*Client, error) {
	if err := link.ValidateServer(server); err != nil {
		return nil, errors.New("servidor inválido: use https:// (http só em localhost)")
	}
	base := &url.URL{Scheme: server.Scheme, Host: server.Host, Path: strings.TrimSuffix(server.Path, "/")}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: requestTimeout}
	}
	// Nunca seguir redirecionamentos: um redirecionamento poderia levar a
	// requisição (e o token) para outro host.
	hc := *httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{server: base, token: token, http: &hc}, nil
}

// CreateParams são os parâmetros de criação.
type CreateParams struct {
	Payload []byte
	// TTL zero não é enviado: vale o padrão do servidor.
	TTL      time.Duration
	MaxViews int
	// CorrelationID é opcional e o servidor o vê em texto claro.
	CorrelationID string
}

// CreateResult é a resposta de criação.
type CreateResult struct {
	ID        string
	Ref       string // só se o servidor tem webhooks configurados
	ExpiresAt time.Time
}

// Create envia um payload cifrado.
func (c *Client) Create(ctx context.Context, p CreateParams) (CreateResult, error) {
	fields := map[string]any{
		"payload":   b64.EncodeToString(p.Payload),
		"max_views": p.MaxViews,
	}
	if p.TTL != 0 {
		fields["ttl_seconds"] = int(p.TTL / time.Second)
	}
	if p.CorrelationID != "" { // um servidor antigo recusa campo desconhecido
		fields["correlation_id"] = p.CorrelationID
	}
	body, _ := json.Marshal(fields)
	var out struct {
		ID        string    `json:"id"`
		Ref       string    `json:"ref"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/secrets", body, http.StatusCreated, &out); err != nil {
		return CreateResult{}, err
	}
	return CreateResult{ID: out.ID, Ref: cleanText(out.Ref), ExpiresAt: out.ExpiresAt}, nil
}

// Meta descreve um segredo sem consumi-lo.
type Meta struct {
	PasswordRequired bool      `json:"password_required"`
	ViewsRemaining   int       `json:"views_remaining"`
	ExpiresAt        time.Time `json:"expires_at"`
	// RecipientKeyID (hex) é preenchido se o segredo foi cifrado para uma chave pública.
	RecipientKeyID string `json:"recipient_key_id"`
}

// Meta consulta um segredo SEM gastar uma leitura.
func (c *Client) Meta(ctx context.Context, id string) (Meta, error) {
	var m Meta
	err := c.do(ctx, http.MethodGet, "/v1/secrets/"+url.PathEscape(id), nil, http.StatusOK, &m)
	return m, err
}

// Consume gasta uma leitura e devolve o payload cifrado.
func (c *Client) Consume(ctx context.Context, id string) (payload []byte, viewsRemaining int, err error) {
	var out struct {
		Payload        string `json:"payload"`
		ViewsRemaining int    `json:"views_remaining"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/secrets/"+url.PathEscape(id)+"/consume", nil, http.StatusOK, &out); err != nil {
		return nil, 0, err
	}
	payload, err = b64.DecodeString(out.Payload)
	if err != nil {
		return nil, 0, errors.New("resposta do servidor com payload inválido")
	}
	return payload, out.ViewsRemaining, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, wantStatus int, out any) error {
	u := *c.server
	u.Path += path

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return errors.New("não foi possível montar a requisição")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" && method == http.MethodPost && path == "/v1/secrets" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		// Não repassa err: o *url.Error contém a URL completa da requisição.
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return fmt.Errorf("o certificado de %s não é confiável; a conexão foi recusada", c.server.Host)
		}
		return fmt.Errorf("falha de rede ao falar com %s", c.server.Host)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return errors.New("falha ao ler a resposta do servidor")
	}

	if resp.StatusCode != wantStatus {
		ae := &APIError{Status: resp.StatusCode, Title: http.StatusText(resp.StatusCode)}
		var p struct{ Title, Detail string }
		if json.Unmarshal(data, &p) == nil {
			// O texto vem do servidor, que pode ser desonesto: sem caracteres
			// de controle (escapes de terminal) e com tamanho limitado.
			if t := cleanText(p.Title); t != "" {
				ae.Title = t
			}
			ae.Detail = cleanText(p.Detail)
		}
		return ae
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return errors.New("resposta do servidor em formato inesperado")
		}
	}
	return nil
}
