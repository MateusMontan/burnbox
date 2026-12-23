package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MateusMontan/burnbox/internal/store"
)

var (
	key = []byte("0123456789abcdef0123456789abcdef")
	t0  = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
)

// Valores calculados fora do Go (Python hmac/hashlib): quem valida em outra
// linguagem precisa chegar ao mesmo resultado.
func TestRefAndSignMatchIndependentImplementation(t *testing.T) {
	if got := Ref(key, "q3Zp9tHk1mYw0xA7bC2dEg"); got != "QfhMnEaxaAdS-UVdvn0BVw" {
		t.Errorf("ref: %s", got)
	}
	want := "t=1766156645,v1=955a6a145b5378227baf90f2fbda5cbd642ffce2889f3d34da5eb857a75bd842"
	if got := Sign(key, time.Unix(1766156645, 0), []byte(`{"a":1}`)); got != want {
		t.Errorf("assinatura: %s", got)
	}
}

type received struct {
	body, signature, contentType string
}

type rig struct {
	st     *store.SQLite
	w      *Worker
	clock  time.Time
	got    []received
	status int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "w.db"), 0, store.WithEvents())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	r := &rig{st: st, clock: t0, status: http.StatusNoContent}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.got = append(r.got, received{string(b), req.Header.Get("X-Burnbox-Signature"), req.Header.Get("Content-Type")})
		w.WriteHeader(r.status)
	}))
	t.Cleanup(srv.Close)
	r.w = NewWorker(Options{Queue: st, URL: srv.URL, Secret: key, Now: func() time.Time { return r.clock }})
	return r
}

func (r *rig) create(t *testing.T) {
	t.Helper()
	err := r.st.Create(context.Background(), store.Secret{
		ID: "q3Zp9tHk1mYw0xA7bC2dEg", Ref: "a-ref", CorrelationID: "proposta-1042",
		Payload: []byte("cifrado"), CreatedAt: t0, ExpiresAt: t0.Add(time.Hour), ViewsLeft: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDeliversSignedEventWithoutSecretData(t *testing.T) {
	r := newRig(t)
	r.create(t)
	r.w.DeliverDue(context.Background())
	if len(r.got) != 1 {
		t.Fatalf("entregas: %d", len(r.got))
	}
	got := r.got[0]
	if got.contentType != "application/json" || got.signature != Sign(key, r.clock, []byte(got.body)) {
		t.Errorf("cabeçalhos: %+v", got)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(got.body), &ev); err != nil {
		t.Fatal(err)
	}
	// Exatamente estes campos: nada de id, conteúdo, chave, IP ou tamanho.
	want := map[string]any{"type": "secret.created", "ref": "a-ref", "correlation_id": "proposta-1042",
		"views_remaining": float64(1), "occurred_at": "2026-12-19T12:00:00Z"}
	if len(ev) != len(want)+1 || ev["event_id"] == "" {
		t.Errorf("campos: %v", ev)
	}
	for k, v := range want {
		if ev[k] != v {
			t.Errorf("%s = %v, want %v", k, ev[k], v)
		}
	}
	if strings.Contains(got.body, "q3Zp9tHk1mYw0xA7bC2dEg") || strings.Contains(got.body, "cifrado") {
		t.Errorf("vazamento: %s", got.body)
	}
	r.w.DeliverDue(context.Background())
	if len(r.got) != 1 {
		t.Error("evento entregue não pode sair de novo")
	}
}

func TestRetriesWithBackoffThenGivesUp(t *testing.T) {
	r := newRig(t)
	r.status = http.StatusInternalServerError
	r.create(t)
	ctx := context.Background()
	r.w.DeliverDue(ctx)
	for i, wait := range []time.Duration{2, 4, 8, 16, 32} {
		r.clock = r.clock.Add(wait*time.Second - time.Second)
		r.w.DeliverDue(ctx)
		if len(r.got) != i+1 {
			t.Fatalf("tentativa %d saiu antes da hora (%d)", i+2, len(r.got))
		}
		r.clock = r.clock.Add(time.Second)
		r.w.DeliverDue(ctx)
		if len(r.got) != i+2 {
			t.Fatalf("tentativa %d não saiu (%d)", i+2, len(r.got))
		}
	}
	r.clock = r.clock.Add(time.Hour)
	r.w.DeliverDue(ctx)
	if len(r.got) != 6 {
		t.Fatalf("depois de desistir não tenta mais: %d", len(r.got))
	}
	// Mesmo corpo em todas as tentativas; a assinatura acompanha o relógio.
	if r.got[0].body != r.got[5].body || r.got[0].signature == r.got[5].signature {
		t.Error("corpo deve ser o mesmo e a assinatura deve ser refeita")
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	r := newRig(t)
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer target.Close()
	redirect := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	r.w = NewWorker(Options{Queue: r.st, URL: redirect.URL, Secret: key, Now: func() time.Time { return t0 }})
	r.create(t)
	r.w.DeliverDue(context.Background())
	if followed {
		t.Fatal("seguiu o redirecionamento")
	}
}
