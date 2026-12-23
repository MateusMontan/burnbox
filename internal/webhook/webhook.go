// Package webhook avisa um sistema externo sobre o que acontece com os
// segredos (docs/API.md, "Webhooks"). Os avisos vêm da outbox de
// internal/store e nunca levam conteúdo, id nem chave.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/MateusMontan/burnbox/internal/store"
)

const (
	// SignatureHeader leva "t=<unix>,v1=<hex>".
	SignatureHeader = "X-Burnbox-Signature"

	timeout    = 5 * time.Second
	maxRetries = 5 // depois da primeira tentativa: 2, 4, 8, 16 e 32 s
	batch      = 20
	refBytes   = 16
)

// Ref deriva do id um identificador que pode ser guardado: não permite ler nem
// apagar o segredo (ADR-012).
func Ref(secret []byte, id string) string {
	return base64.RawURLEncoding.EncodeToString(mac(secret, []byte(id))[:refBytes])
}

// Sign assina o corpo junto com o instante do envio, para o receptor recusar
// uma captura antiga reenviada.
func Sign(secret []byte, at time.Time, body []byte) string {
	t := strconv.FormatInt(at.Unix(), 10)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac(secret, append([]byte(t+"."), body...)))
}

func mac(secret, msg []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write(msg)
	return h.Sum(nil)
}

// Queue é a outbox (implementada por store.SQLite).
type Queue interface {
	DueEvents(ctx context.Context, now time.Time, limit int) ([]store.Event, error)
	EventDelivered(ctx context.Context, rowID int64) error
	EventFailed(ctx context.Context, rowID int64, next time.Time, giveUp bool) error
}

// Options reúne o que o entregador precisa.
type Options struct {
	Queue  Queue
	URL    string // definida só pelo operador (sem SSRF)
	Secret []byte
	Logger *slog.Logger
	Now    func() time.Time // padrão: time.Now
}

// Worker entrega os avisos pendentes.
type Worker struct {
	o      Options
	client *http.Client
}

// NewWorker cria o entregador.
func NewWorker(o Options) *Worker {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Worker{o: o, client: &http.Client{
		Timeout: timeout,
		// Um redirecionamento levaria o aviso a um endereço que o operador não escolheu.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Run entrega de tempos em tempos até ctx ser cancelado.
func (w *Worker) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		w.DeliverDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type payload struct {
	EventID        string `json:"event_id"`
	Type           string `json:"type"`
	OccurredAt     string `json:"occurred_at"`
	Ref            string `json:"ref"`
	CorrelationID  string `json:"correlation_id,omitempty"`
	ViewsRemaining int    `json:"views_remaining"`
}

// DeliverDue tenta, uma vez, cada aviso cuja hora chegou.
func (w *Worker) DeliverDue(ctx context.Context) {
	events, err := w.o.Queue.DueEvents(ctx, w.o.Now(), batch)
	if err != nil {
		if ctx.Err() == nil {
			w.o.Logger.Error("webhook: falha ao ler a outbox")
		}
		return
	}
	for _, e := range events {
		status := w.send(ctx, e)
		if ctx.Err() != nil {
			return // encerrando: não conta como falha, sai na próxima subida
		}
		if status >= 200 && status < 300 {
			err = w.o.Queue.EventDelivered(ctx, e.RowID)
		} else {
			giveUp := e.Attempts >= maxRetries
			next := w.o.Now().Add(2 * time.Second << min(e.Attempts, maxRetries))
			err = w.o.Queue.EventFailed(ctx, e.RowID, next, giveUp)
			// Sem a URL (pode ter token) e sem o erro de rede (que a repete).
			w.o.Logger.Warn("webhook: entrega falhou", "type", e.Type, "attempt", e.Attempts+1, "status", status, "gave_up", giveUp)
		}
		if err != nil {
			w.o.Logger.Error("webhook: falha ao atualizar a outbox")
		}
	}
}

// send devolve o status HTTP, ou 0 se a requisição não chegou a ter resposta.
func (w *Worker) send(ctx context.Context, e store.Event) int {
	body, err := json.Marshal(payload{
		EventID: e.ID, Type: e.Type, OccurredAt: e.OccurredAt.Format(time.RFC3339),
		Ref: e.Ref, CorrelationID: e.CorrelationID, ViewsRemaining: e.ViewsRemaining,
	})
	if err != nil {
		return 0
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.o.URL, bytes.NewReader(body))
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, Sign(w.o.Secret, w.o.Now(), body))
	resp, err := w.client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	return resp.StatusCode
}
