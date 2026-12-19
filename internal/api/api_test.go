package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MateusMontan/burnbox/internal/config"
	"github.com/MateusMontan/burnbox/internal/format"
	"github.com/MateusMontan/burnbox/internal/store"
)

type harness struct {
	t      *testing.T
	h      http.Handler
	clock  *time.Time
	logs   *bytes.Buffer
	srvCfg config.Config
}

func baseConfig() config.Config {
	return config.Config{
		MaxPayload: format.MaxPayload, MaxTTL: 7 * 24 * time.Hour,
		RatePerMin: 0, MaxTotalBytes: 0,
	}
}

func newHarness(t *testing.T, mod func(*config.Config)) *harness {
	t.Helper()
	cfg := baseConfig()
	if mod != nil {
		mod(&cfg)
	}
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "api.db"), cfg.MaxTotalBytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	clock := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	logs := &bytes.Buffer{}
	h := New(Options{
		Store: st, Config: cfg, Now: func() time.Time { return clock },
		Logger: slog.New(slog.NewJSONHandler(logs, nil)),
	})
	return &harness{t: t, h: h, clock: &clock, logs: logs, srvCfg: cfg}
}

// payload válido na FORMA (o servidor não decifra; não há criptografia aqui).
func validPayload() string {
	p := format.Build(0, nil, bytes.Repeat([]byte{1}, format.NonceSize), bytes.Repeat([]byte{2}, format.BlockSize+format.TagSize))
	return b64.EncodeToString(p)
}

func (hn *harness) do(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	hn.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if method == http.MethodPost && body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	hn.h.ServeHTTP(w, r)
	return w
}

func createBody(payload string, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{"payload":%q%s}`, payload, extra)
}

func (hn *harness) create(body string, headers ...string) (*httptest.ResponseRecorder, string) {
	hn.t.Helper()
	w := hn.do("POST", "/v1/secrets", body, headers...)
	var out struct{ ID string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out.ID
}

func TestCreateAndConsume(t *testing.T) {
	hn := newHarness(t, nil)
	pl := validPayload()

	w, id := hn.create(createBody(pl, `"ttl_seconds":3600`))
	if w.Code != http.StatusCreated || id == "" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var cr createResponse
	_ = json.Unmarshal(w.Body.Bytes(), &cr)
	if cr.ExpiresAt != hn.clock.Add(time.Hour).Format(time.RFC3339) {
		t.Errorf("expires_at = %s", cr.ExpiresAt)
	}

	w = hn.do("POST", "/v1/secrets/"+id+"/consume", "")
	if w.Code != http.StatusOK {
		t.Fatalf("consume: %d %s", w.Code, w.Body)
	}
	var out consumeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Payload != pl || out.ViewsRemaining != 0 {
		t.Fatalf("resposta inesperada: %+v", out)
	}

	if w = hn.do("POST", "/v1/secrets/"+id+"/consume", ""); w.Code != http.StatusNotFound {
		t.Fatalf("segunda leitura: %d", w.Code)
	}
}

func TestMetaIsNonDestructive(t *testing.T) {
	hn := newHarness(t, nil)
	_, id := hn.create(createBody(validPayload(), `"max_views":2`))

	for range 5 { // bots de pré-visualização podem chamar quantas vezes quiserem
		w := hn.do("GET", "/v1/secrets/"+id, "")
		var m metaResponse
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		if w.Code != 200 || m.ViewsRemaining != 2 || m.PasswordRequired {
			t.Fatalf("meta: %d %s", w.Code, w.Body)
		}
	}
	for i := range 2 {
		if w := hn.do("POST", "/v1/secrets/"+id+"/consume", ""); w.Code != 200 {
			t.Fatalf("leitura %d falhou depois dos GET: %d", i+1, w.Code)
		}
	}
	if w := hn.do("GET", "/v1/secrets/"+id, ""); w.Code != 404 {
		t.Fatalf("meta de segredo consumido: %d", w.Code)
	}
}

func TestMetaReportsPassword(t *testing.T) {
	hn := newHarness(t, nil)
	p := format.Build(format.FlagPassword, make([]byte, format.SaltSize), make([]byte, format.NonceSize), make([]byte, format.BlockSize+format.TagSize))
	_, id := hn.create(createBody(b64.EncodeToString(p), ""))
	var m metaResponse
	w := hn.do("GET", "/v1/secrets/"+id, "")
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	if !m.PasswordRequired {
		t.Fatalf("deveria indicar senha: %s", w.Body)
	}
}

func TestMetaNotFoundMatchesConsume(t *testing.T) {
	hn := newHarness(t, nil)
	id := strings.Repeat("A", 22)
	a := hn.do("GET", "/v1/secrets/"+id, "")
	b := hn.do("POST", "/v1/secrets/"+id+"/consume", "")
	if a.Code != 404 || a.Body.String() != b.Body.String() {
		t.Fatalf("respostas diferentes: %d %q vs %q", a.Code, a.Body, b.Body)
	}
}

func TestMaxViews(t *testing.T) {
	hn := newHarness(t, nil)
	_, id := hn.create(createBody(validPayload(), `"max_views":2`))
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusNotFound} {
		if w := hn.do("POST", "/v1/secrets/"+id+"/consume", ""); w.Code != want {
			t.Fatalf("leitura %d: %d, esperado %d", i+1, w.Code, want)
		}
	}
}

func TestExpiry(t *testing.T) {
	hn := newHarness(t, nil)
	_, id := hn.create(createBody(validPayload(), `"ttl_seconds":60`))
	*hn.clock = hn.clock.Add(61 * time.Second)
	if w := hn.do("POST", "/v1/secrets/"+id+"/consume", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expirado deveria ser 404, veio %d", w.Code)
	}
}

// Sem oráculo: inexistente, malformado, expirado e já consumido são indistinguíveis.
func TestNotFoundResponsesAreIdentical(t *testing.T) {
	hn := newHarness(t, nil)
	_, used := hn.create(createBody(validPayload(), ""))
	hn.do("POST", "/v1/secrets/"+used+"/consume", "")
	_, expired := hn.create(createBody(validPayload(), `"ttl_seconds":60`))
	*hn.clock = hn.clock.Add(2 * time.Minute)

	ref := hn.do("POST", "/v1/secrets/"+strings.Repeat("A", 22)+"/consume", "")
	for name, id := range map[string]string{"consumido": used, "expirado": expired, "malformado": "xx", "longo": strings.Repeat("z", 200)} {
		w := hn.do("POST", "/v1/secrets/"+id+"/consume", "")
		if w.Code != ref.Code || w.Body.String() != ref.Body.String() {
			t.Errorf("%s difere do inexistente: %d %q vs %d %q", name, w.Code, w.Body, ref.Code, ref.Body)
		}
	}
}

func TestCreateValidation(t *testing.T) {
	hn := newHarness(t, func(c *config.Config) { c.MaxPayload = 1024 })
	pl := validPayload()
	big := b64.EncodeToString(make([]byte, 2048))

	cases := []struct {
		name string
		body string
		want int
	}{
		{"json quebrado", `{"payload":`, 400},
		{"campo desconhecido", createBody(pl, `"extra":1`), 400},
		{"dois objetos", createBody(pl, "") + `{}`, 400},
		{"sem payload", `{}`, 400},
		{"base64 inválido", `{"payload":"@@@@"}`, 400},
		{"com padding", createBody(pl+"==", ""), 400},
		{"formato inválido", createBody(b64.EncodeToString([]byte("não sou um payload v1")), ""), 400},
		{"versão errada", createBody(b64.EncodeToString(append([]byte{2, 0}, make([]byte, 300)...)), ""), 400},
		{"grande demais", createBody(big, ""), 413},
		{"corpo enorme", `{"payload":"` + strings.Repeat("A", 100000) + `"}`, 413},
		{"ttl curto", createBody(pl, `"ttl_seconds":59`), 422},
		{"ttl zero", createBody(pl, `"ttl_seconds":0`), 422},
		{"ttl negativo", createBody(pl, `"ttl_seconds":-5`), 422},
		{"ttl longo", createBody(pl, `"ttl_seconds":604801`), 422},
		// 2^55 + 3600: multiplicado por 1e9 (ns) dá overflow de int64 e "vira" exatamente 1 hora.
		{"ttl com overflow que embrulha para 1h", createBody(pl, `"ttl_seconds":36028797018967568`), 422},
		{"ttl int64 máximo", createBody(pl, `"ttl_seconds":9223372036854775807`), 422},
		{"views zero", createBody(pl, `"max_views":0`), 422},
		{"views 11", createBody(pl, `"max_views":11`), 422},
		{"ttl no limite", createBody(pl, `"ttl_seconds":604800`), 201},
		{"views no limite", createBody(pl, `"max_views":10`), 201},
	}
	for _, c := range cases {
		w, _ := hn.create(c.body)
		if w.Code != c.want {
			t.Errorf("%s: %d (esperado %d): %.200s", c.name, w.Code, c.want, w.Body)
		}
	}
}

func TestContentType(t *testing.T) {
	hn := newHarness(t, nil)
	w := hn.do("POST", "/v1/secrets", createBody(validPayload(), ""), "Content-Type", "text/plain")
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("got %d", w.Code)
	}
	w = hn.do("POST", "/v1/secrets", createBody(validPayload(), ""), "Content-Type", "application/json; charset=utf-8")
	if w.Code != http.StatusCreated {
		t.Fatalf("charset deveria ser aceito: %d", w.Code)
	}
}

func TestAuth(t *testing.T) {
	token := "um-token-de-teste-bem-longo"
	hn := newHarness(t, func(c *config.Config) { c.APIToken = token })
	body := createBody(validPayload(), "")

	for name, hdr := range map[string][]string{
		"sem cabeçalho":  nil,
		"esquema errado": {"Authorization", "Basic " + token},
		"token errado":   {"Authorization", "Bearer outro-token"},
		"token vazio":    {"Authorization", "Bearer "},
		"prefixo":        {"Authorization", "Bearer " + token[:10]},
	} {
		w, _ := hn.create(body, hdr...)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	w, id := hn.create(body, "Authorization", "Bearer "+token)
	if w.Code != http.StatusCreated {
		t.Fatalf("token certo: %d", w.Code)
	}
	// A leitura NUNCA exige token.
	if w := hn.do("POST", "/v1/secrets/"+id+"/consume", ""); w.Code != http.StatusOK {
		t.Fatalf("consume sem token: %d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	hn := newHarness(t, func(c *config.Config) { c.RatePerMin = 10 }) // burst = 5
	var limited *httptest.ResponseRecorder
	for range 20 {
		w := hn.do("POST", "/v1/secrets/"+strings.Repeat("A", 22)+"/consume", "")
		if w.Code == http.StatusTooManyRequests {
			limited = w
			break
		}
	}
	if limited == nil {
		t.Fatal("nunca bloqueou")
	}
	if limited.Header().Get("Retry-After") == "" {
		t.Error("falta Retry-After")
	}
	// /healthz não entra no limite.
	if w := hn.do("GET", "/healthz", ""); w.Code != http.StatusOK {
		t.Errorf("healthz: %d", w.Code)
	}
}

func TestRateLimitIgnoresSpoofedForwardedFor(t *testing.T) {
	hn := newHarness(t, func(c *config.Config) { c.RatePerMin = 10 })
	blocked := false
	for i := range 30 {
		w := hn.do("POST", "/v1/secrets/"+strings.Repeat("A", 22)+"/consume", "",
			"X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
		blocked = blocked || w.Code == http.StatusTooManyRequests
	}
	if !blocked {
		t.Fatal("X-Forwarded-For forjado escapou do limite")
	}
}

func TestSecurityHeadersEverywhere(t *testing.T) {
	hn := newHarness(t, nil)
	for _, w := range []*httptest.ResponseRecorder{
		hn.do("GET", "/healthz", ""),
		hn.do("POST", "/v1/secrets", `{}`),
		hn.do("GET", "/nao-existe", ""),
		hn.do("POST", "/v1/secrets/xx/consume", ""),
	} {
		for h, want := range map[string]string{
			"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
		} {
			if got := w.Header().Get(h); got != want {
				t.Errorf("%d: %s = %q", w.Code, h, got)
			}
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Strict-Transport-Security") == "" {
			t.Errorf("%d: faltam CSP/HSTS", w.Code)
		}
	}
}

func TestErrorsAreProblemJSON(t *testing.T) {
	hn := newHarness(t, nil)
	w := hn.do("GET", "/nao-existe", "")
	if w.Code != 404 || w.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Content-Type"))
	}
	var p problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Status != 404 || p.Title == "" || p.Type == "" {
		t.Fatalf("problem inválido: %+v %v", p, err)
	}
}

func TestErrorsNeverEchoInput(t *testing.T) {
	hn := newHarness(t, nil)
	marker := "MARCADOR-SENSIVEL-123"
	for _, w := range []*httptest.ResponseRecorder{
		hn.do("POST", "/v1/secrets", `{"payload":"`+marker+`"}`),
		hn.do("POST", "/v1/secrets", `{"`+marker+`":1}`),
		hn.do("POST", "/v1/secrets/"+marker+"/consume", ""),
	} {
		if strings.Contains(w.Body.String(), marker) {
			t.Errorf("resposta %d repete a entrada: %s", w.Code, w.Body)
		}
	}
}

func TestLogsNeverContainSecretsOrIDs(t *testing.T) {
	hn := newHarness(t, func(c *config.Config) { c.APIToken = "token-de-teste-1234567" })
	pl := validPayload()
	_, id := hn.create(createBody(pl, ""), "Authorization", "Bearer token-de-teste-1234567")
	hn.do("POST", "/v1/secrets/"+id+"/consume", "")
	hn.do("POST", "/v1/secrets/"+id+"/consume", "")

	logs := hn.logs.String()
	if logs == "" {
		t.Fatal("nenhum log gerado")
	}
	for name, secret := range map[string]string{"id": id, "payload": pl, "token": "token-de-teste-1234567"} {
		if strings.Contains(logs, secret) {
			t.Errorf("o log contém o %s", name)
		}
	}
	if !strings.Contains(logs, "/v1/secrets/{id}/consume") {
		t.Error("o log deveria registrar a rota como padrão, não o caminho real")
	}
}

func TestStorageFull(t *testing.T) {
	hn := newHarness(t, func(c *config.Config) { c.MaxTotalBytes = 300 })
	if w, _ := hn.create(createBody(validPayload(), "")); w.Code != http.StatusCreated {
		t.Fatalf("primeiro: %d", w.Code)
	}
	w, _ := hn.create(createBody(validPayload(), ""))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("cota: %d", w.Code)
	}
}

func TestHealth(t *testing.T) {
	hn := newHarness(t, nil)
	w := hn.do("GET", "/healthz", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ok") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestPanicIsRecovered(t *testing.T) {
	log := slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))
	h := recoverer(log, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("MARCADOR-SENSIVEL") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "MARCADOR") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
