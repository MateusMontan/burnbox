package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openEvents(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "ev.db"), 0, WithEvents())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func watched(id string, views int, ttl time.Duration) Secret {
	s := secret(id, views, ttl)
	s.Ref, s.CorrelationID = "ref-"+id, "corr-"+id
	return s
}

// types devolve os eventos pendentes como "tipo:views".
func types(t *testing.T, s *SQLite, now time.Time) string {
	t.Helper()
	evs, err := s.DueEvents(context.Background(), now, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range evs {
		if len(e.ID) != 36 || seen[e.ID] {
			t.Errorf("event_id deve ser um UUID único: %q", e.ID)
		}
		seen[e.ID] = true
		out = append(out, strings.TrimPrefix(e.Type, "secret.")+":"+string(rune('0'+e.ViewsRemaining)))
	}
	return strings.Join(out, " ")
}

func TestEventsFollowTheSecretLifecycle(t *testing.T) {
	s, ctx := openEvents(t), context.Background()
	if err := s.Create(ctx, watched("a", 2, time.Hour)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.Consume(ctx, "a", t0); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := types(t, s, t0), "created:2 consumed:1 consumed:0 exhausted:0"; got != want {
		t.Fatalf("eventos: %q, want %q", got, want)
	}
}

func TestExpiredEmitsOnce(t *testing.T) {
	s, ctx := openEvents(t), context.Background()
	if err := s.Create(ctx, watched("a", 1, time.Minute)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.DeleteExpired(ctx, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := types(t, s, t0.Add(time.Hour)), "created:1 expired:1"; got != want {
		t.Fatalf("eventos: %q, want %q", got, want)
	}
}

// Outbox transacional: se o aviso não puder ser gravado, a mudança não acontece.
func TestEventAndChangeAreAtomic(t *testing.T) {
	s, ctx := openEvents(t), context.Background()
	if err := s.Create(ctx, watched("a", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE webhook_outbox`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(ctx, "a", t0); err == nil {
		t.Fatal("deveria falhar")
	}
	if _, err := s.Peek(ctx, "a", t0); err != nil {
		t.Fatalf("a leitura não pode ter sido gasta: %v", err)
	}
	if err := s.Create(ctx, watched("b", 1, time.Hour)); err == nil {
		t.Fatal("criação deveria falhar")
	}
	if _, err := s.Peek(ctx, "b", t0); err == nil {
		t.Fatal("o segredo não pode ter sido gravado")
	}
}

func TestNoEventsWhenDisabledOrWithoutRef(t *testing.T) {
	ctx := context.Background()
	off := open(t, 0)
	if err := off.Create(ctx, watched("a", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := types(t, off, t0); got != "" {
		t.Errorf("desligado: %q", got)
	}
	// Segredo criado antes de os webhooks serem ligados não tem ref.
	on := openEvents(t)
	if err := on.Create(ctx, secret("b", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := on.Consume(ctx, "b", t0); err != nil {
		t.Fatal(err)
	}
	if got := types(t, on, t0); got != "" {
		t.Errorf("sem ref: %q", got)
	}
}

// Banco criado pela v0.3.0: as colunas novas não existem.
func TestOpensDatabaseFromPreviousVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE secrets (id TEXT PRIMARY KEY, payload BLOB NOT NULL, expires_at INTEGER NOT NULL,
		views_left INTEGER NOT NULL CHECK (views_left >= 0), created_at INTEGER NOT NULL) STRICT;
		INSERT INTO secrets VALUES ('velho', x'01', 4102444800, 1, 0);`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	for range 2 { // abrir de novo não pode tentar recriar as colunas
		s, err := OpenSQLite(path, 0, WithEvents())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Create(context.Background(), watched("n"+time.Now().Format("150405.000000000"), 1, time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Peek(context.Background(), "velho", t0); err != nil {
			t.Fatalf("segredo antigo: %v", err)
		}
		s.Close()
		time.Sleep(time.Millisecond)
	}
}
