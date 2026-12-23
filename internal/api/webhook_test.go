package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MateusMontan/burnbox/internal/store"
	"github.com/MateusMontan/burnbox/internal/webhook"
)

const webhookKey = "0123456789abcdef0123456789abcdef"

func TestCreateReturnsRefOnlyWhenWebhookSecretIsSet(t *testing.T) {
	hn := newHarness(t, nil)
	w := hn.do("POST", "/v1/secrets", createBody(validPayload(), `"correlation_id":"proposta-1042"`))
	if w.Code != 201 || strings.Contains(w.Body.String(), `"ref"`) {
		t.Fatalf("sem segredo de webhook: %d %s", w.Code, w.Body)
	}

	hn = newHarness(t, nil)
	cfg := baseConfig()
	cfg.WebhookSecret = webhookKey
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "ref.db"), 0, store.WithEvents())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hn.h = New(Options{Store: st, Config: cfg, Now: func() time.Time { return *hn.clock }})

	w = hn.do("POST", "/v1/secrets", createBody(validPayload(), `"correlation_id":"proposta-1042"`))
	var res struct{ ID, Ref string }
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if res.Ref != webhook.Ref([]byte(webhookKey), res.ID) {
		t.Errorf("ref = %q", res.Ref)
	}
	evs, err := st.DueEvents(context.Background(), *hn.clock, 10)
	if err != nil || len(evs) != 1 || evs[0].Ref != res.Ref || evs[0].CorrelationID != "proposta-1042" {
		t.Fatalf("evento: %+v %v", evs, err)
	}
}

func TestCorrelationIDValidation(t *testing.T) {
	hn := newHarness(t, nil)
	for value, want := range map[string]int{
		"proposta-1042": 201, "A.b_c:d-9": 201, strings.Repeat("a", 64): 201,
		"": 422, "com espaço": 422, "a/b": 422, "a\n": 422, strings.Repeat("a", 65): 422,
	} {
		raw, _ := json.Marshal(value)
		w := hn.do("POST", "/v1/secrets", createBody(validPayload(), `"correlation_id":`+string(raw)))
		if w.Code != want {
			t.Errorf("%q: %d, want %d", value, w.Code, want)
		}
	}
}
