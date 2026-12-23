// Package api implementa a API REST v1 (docs/API.md).
//
// REGRA DE ARQUITETURA: este pacote não pode importar internal/seal. O servidor
// só valida a FORMA do payload (internal/format) e nunca consegue decifrá-lo.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/MateusMontan/burnbox/internal/config"
	"github.com/MateusMontan/burnbox/internal/format"
	"github.com/MateusMontan/burnbox/internal/link"
	"github.com/MateusMontan/burnbox/internal/ratelimit"
	"github.com/MateusMontan/burnbox/internal/store"
	"github.com/MateusMontan/burnbox/internal/web"
	"github.com/MateusMontan/burnbox/internal/webhook"
)

const (
	defaultTTL      = 24 * time.Hour
	defaultViews    = 1
	maxViews        = 10
	jsonOverhead    = 1024 // margem para os demais campos do JSON
	healthTimeout   = 2 * time.Second
	consumeBodyMax  = 1024
	storageFullWait = 60
)

var b64 = base64.RawURLEncoding

var correlationRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// Options reúne as dependências do servidor.
type Options struct {
	Store  store.Store
	Config config.Config
	Logger *slog.Logger
	Web    *web.Site        // nil = sem página de leitura
	Now    func() time.Time // padrão: time.Now; injetável em testes
}

type server struct {
	store   store.Store
	cfg     config.Config
	log     *slog.Logger
	now     func() time.Time
	limiter *ratelimit.Limiter
	// SHA-256 do token esperado: comparar digests em tempo constante evita
	// vazar o comprimento do token.
	tokenSum   [sha256.Size]byte
	needsToken bool
	maxBody    int64
}

// New devolve o http.Handler completo (rotas + middlewares).
func New(o Options) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	burst := max(5, o.Config.RatePerMin/2)
	s := &server{
		store:   o.Store,
		cfg:     o.Config,
		log:     o.Logger,
		now:     o.Now,
		limiter: ratelimit.New(o.Config.RatePerMin, burst),
		// base64 aumenta 4/3 o tamanho do payload.
		maxBody: int64(b64.EncodedLen(o.Config.MaxPayload)) + jsonOverhead,
	}
	if o.Config.APIToken != "" {
		s.needsToken = true
		s.tokenSum = sha256.Sum256([]byte(o.Config.APIToken))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/secrets", s.limited(s.create))
	mux.HandleFunc("POST /v1/secrets/{id}/consume", s.limited(s.consume))
	mux.HandleFunc("GET /v1/secrets/{id}", s.limited(s.meta))
	mux.HandleFunc("GET /healthz", s.health)
	if o.Web != nil {
		mux.HandleFunc("GET /{$}", o.Web.Send)
		mux.HandleFunc("GET /s/{id}", o.Web.Page)
		mux.HandleFunc("GET /web/{file}", o.Web.Asset)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, "not-found", "Not found", "")
	})

	return recoverer(s.log, logging(s.log, securityHeaders(mux)))
}

// limited aplica o limite de taxa por IP antes do handler.
func (s *server) limited(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := ratelimit.Key(ratelimit.ClientIP(r, s.cfg.TrustedProxies))
		if ok, wait := s.limiter.Allow(ip, s.now()); !ok {
			retryAfter(w, int(wait/time.Second)+1)
			writeProblem(w, http.StatusTooManyRequests, "rate-limited", "Too many requests", "Limite de requisições excedido.")
			return
		}
		next(w, r)
	}
}

type createRequest struct {
	Payload    *string `json:"payload"`
	TTLSeconds *int    `json:"ttl_seconds"`
	MaxViews   *int    `json:"max_views"`
	// Rótulo opaco que volta nos webhooks. O servidor o vê em texto claro.
	CorrelationID *string `json:"correlation_id"`
}

type createResponse struct {
	ID        string `json:"id"`
	Ref       string `json:"ref,omitempty"`
	ExpiresAt string `json:"expires_at"`
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, "unauthorized", "Unauthorized", "Token de criação ausente ou inválido.")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported-media-type", "Unsupported media type", "Use Content-Type: application/json.")
		return
	}

	var req createRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeProblem(w, http.StatusRequestEntityTooLarge, "payload-too-large", "Payload too large", "O corpo excede o limite.")
			return
		}
		writeProblem(w, http.StatusBadRequest, "invalid-request", "Invalid request", "JSON inválido.")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) { // exatamente um objeto JSON
		writeProblem(w, http.StatusBadRequest, "invalid-request", "Invalid request", "JSON inválido.")
		return
	}

	if req.Payload == nil {
		writeProblem(w, http.StatusBadRequest, "invalid-request", "Invalid request", "O campo payload é obrigatório.")
		return
	}
	// Recusa cedo, antes de alocar o decodificado, o que excede o limite.
	if b64.DecodedLen(len(*req.Payload)) > s.cfg.MaxPayload {
		writeProblem(w, http.StatusRequestEntityTooLarge, "payload-too-large", "Payload too large",
			"O payload decodificado excede o limite configurado.")
		return
	}
	payload, err := b64.DecodeString(*req.Payload)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid-payload", "Invalid payload", "O payload deve ser base64url sem padding.")
		return
	}
	if len(payload) > s.cfg.MaxPayload {
		writeProblem(w, http.StatusRequestEntityTooLarge, "payload-too-large", "Payload too large",
			"O payload decodificado excede o limite configurado.")
		return
	}
	if _, err := format.Parse(payload); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid-payload", "Invalid payload", "O payload não está num formato conhecido.")
		return
	}

	ttl := min(defaultTTL, s.cfg.MaxTTL)
	if req.TTLSeconds != nil {
		// Compara em SEGUNDOS, antes de converter para time.Duration (ns):
		// multiplicar primeiro permitia overflow de int64, e um valor enorme
		// "embrulhava" para um TTL aparentemente válido.
		secs := int64(*req.TTLSeconds)
		if secs < int64(config.MinTTL/time.Second) || secs > int64(s.cfg.MaxTTL/time.Second) {
			writeProblem(w, http.StatusUnprocessableEntity, "invalid-ttl", "Invalid TTL", "ttl_seconds fora do intervalo permitido.")
			return
		}
		ttl = time.Duration(secs) * time.Second
	}
	views := defaultViews
	if req.MaxViews != nil {
		views = *req.MaxViews
		if views < 1 || views > maxViews {
			writeProblem(w, http.StatusUnprocessableEntity, "invalid-max-views", "Invalid max_views", "max_views deve estar entre 1 e 10.")
			return
		}
	}

	var correlationID string
	if req.CorrelationID != nil {
		if !correlationRe.MatchString(*req.CorrelationID) {
			writeProblem(w, http.StatusUnprocessableEntity, "invalid-correlation-id", "Invalid correlation_id",
				"correlation_id deve ter de 1 a 64 caracteres entre letras, números e . _ : -")
			return
		}
		correlationID = *req.CorrelationID
	}

	id, err := link.NewID()
	if err != nil {
		s.internalError(w, r, "new id")
		return
	}
	now := s.now().UTC()
	sec := store.Secret{ID: id, Payload: payload, CreatedAt: now, ExpiresAt: now.Add(ttl), ViewsLeft: views, CorrelationID: correlationID}
	if s.cfg.WebhookSecret != "" {
		sec.Ref = webhook.Ref([]byte(s.cfg.WebhookSecret), id)
	}

	if err := s.store.Create(r.Context(), sec); err != nil {
		if errors.Is(err, store.ErrQuotaExceeded) {
			retryAfter(w, storageFullWait)
			writeProblem(w, http.StatusServiceUnavailable, "storage-full", "Storage full", "Armazenamento cheio; tente mais tarde.")
			return
		}
		s.internalError(w, r, "create")
		return
	}
	writeJSON(w, http.StatusCreated, createResponse{ID: id, Ref: sec.Ref, ExpiresAt: sec.ExpiresAt.Format(time.RFC3339)})
}

type consumeResponse struct {
	Payload        string `json:"payload"`
	ViewsRemaining int    `json:"views_remaining"`
}

func (s *server) consume(w http.ResponseWriter, r *http.Request) {
	// O corpo deve estar vazio; limitar evita que alguém envie lixo grande.
	r.Body = http.MaxBytesReader(w, r.Body, consumeBodyMax)

	id := r.PathValue("id")
	// Id malformado, inexistente, expirado e consumido recebem a MESMA resposta.
	if !link.ValidID(id) {
		s.notFound(w)
		return
	}
	sec, err := s.store.Consume(r.Context(), id, s.now())
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w)
		return
	}
	if err != nil {
		s.internalError(w, r, "consume")
		return
	}
	writeJSON(w, http.StatusOK, consumeResponse{Payload: b64.EncodeToString(sec.Payload), ViewsRemaining: sec.ViewsLeft})
}

type metaResponse struct {
	PasswordRequired bool   `json:"password_required"`
	ViewsRemaining   int    `json:"views_remaining"`
	ExpiresAt        string `json:"expires_at"`
	// Só nos segredos cifrados para uma chave pública (v2).
	RecipientKeyID string `json:"recipient_key_id,omitempty"`
}

// meta é NÃO destrutivo (seguro para bots de pré-visualização): informa se há
// senha e quantas leituras restam, sem gastar nenhuma.
func (s *server) meta(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !link.ValidID(id) {
		s.notFound(w)
		return
	}
	sec, err := s.store.Peek(r.Context(), id, s.now())
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w)
		return
	}
	if err != nil {
		s.internalError(w, r, "peek")
		return
	}
	p, err := format.Parse(sec.Payload)
	if err != nil {
		s.internalError(w, r, "parse stored payload")
		return
	}
	writeJSON(w, http.StatusOK, metaResponse{
		PasswordRequired: p.HasPassword(),
		ViewsRemaining:   sec.ViewsLeft,
		ExpiresAt:        sec.ExpiresAt.Format(time.RFC3339),
		RecipientKeyID:   hex.EncodeToString(p.KeyID),
	})
}

func (s *server) notFound(w http.ResponseWriter) {
	writeProblem(w, http.StatusNotFound, "not-found", "Not found", "Segredo inexistente, expirado ou já consumido.")
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := contextWithTimeout(r, healthTimeout)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "unhealthy", "Unhealthy", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// authorized confere o bearer token de criação, quando configurado.
func (s *server) authorized(r *http.Request) bool {
	if !s.needsToken {
		return true
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return subtle.ConstantTimeCompare(sum[:], s.tokenSum[:]) == 1
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

// internalError registra só o contexto (sem dados do usuário) e responde 500.
func (s *server) internalError(w http.ResponseWriter, r *http.Request, op string) {
	s.log.Error("internal error", "op", op, "route", r.Pattern)
	writeProblem(w, http.StatusInternalServerError, "internal", "Internal error", "")
}
