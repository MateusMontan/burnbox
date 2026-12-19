package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, maxTotal int64) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "test.db"), maxTotal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func secret(id string, views int, ttl time.Duration) Secret {
	return Secret{ID: id, Payload: []byte("payload-" + id), CreatedAt: t0, ExpiresAt: t0.Add(ttl), ViewsLeft: views}
}

func TestCreateAndConsumeOnce(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	if err := s.Create(ctx, secret("a", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Consume(ctx, "a", t0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Payload, []byte("payload-a")) || got.ViewsLeft != 0 {
		t.Fatalf("resultado inesperado: %+v", got)
	}
	if _, err := s.Consume(ctx, "a", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("segunda leitura: got %v, want ErrNotFound", err)
	}
}

func TestConsumeIsActuallyDeleted(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	_ = s.Create(ctx, secret("a", 1, time.Hour))
	_, _ = s.Consume(ctx, "a", t0)
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM secrets`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("registro não foi apagado: n=%d err=%v", n, err)
	}
}

func TestMultipleViews(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	_ = s.Create(ctx, secret("a", 3, time.Hour))
	for want := 2; want >= 0; want-- {
		got, err := s.Consume(ctx, "a", t0)
		if err != nil || got.ViewsLeft != want {
			t.Fatalf("views_left = %d (err %v), esperado %d", got.ViewsLeft, err, want)
		}
	}
	if _, err := s.Consume(ctx, "a", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestExpiredIsNotDelivered(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	_ = s.Create(ctx, secret("a", 1, time.Minute))
	if _, err := s.Consume(ctx, "a", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no instante exato do vencimento: got %v", err)
	}
	if _, err := s.Consume(ctx, "a", t0.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("depois do vencimento: got %v", err)
	}
}

func TestNotFound(t *testing.T) {
	s := open(t, 0)
	if _, err := s.Consume(context.Background(), "nada", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

// O teste mais importante: leituras simultâneas nunca entregam o segredo
// mais vezes do que o permitido.
func TestConcurrentConsumeNeverOverdelivers(t *testing.T) {
	for _, views := range []int{1, 5} {
		s, ctx := open(t, 0), context.Background()
		_ = s.Create(ctx, secret("a", views, time.Hour))

		var ok atomic.Int32
		var wg sync.WaitGroup
		for range 60 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.Consume(ctx, "a", t0); err == nil {
					ok.Add(1)
				} else if !errors.Is(err, ErrNotFound) {
					t.Errorf("erro inesperado: %v", err)
				}
			}()
		}
		wg.Wait()
		if int(ok.Load()) != views {
			t.Fatalf("max_views=%d, mas %d leituras tiveram sucesso", views, ok.Load())
		}
	}
}

func TestQuota(t *testing.T) {
	s, ctx := open(t, int64(len("payload-a")*2)), context.Background()
	if err := s.Create(ctx, secret("a", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, secret("b", 1, time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, secret("c", 1, time.Hour)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("got %v, want ErrQuotaExceeded", err)
	}
	// Liberar espaço (consumindo) permite novos segredos.
	_, _ = s.Consume(ctx, "a", t0)
	if err := s.Create(ctx, secret("c", 1, time.Hour)); err != nil {
		t.Fatalf("depois de liberar espaço: %v", err)
	}
}

func TestDeleteExpired(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	_ = s.Create(ctx, secret("curto", 1, time.Minute))
	_ = s.Create(ctx, secret("longo", 1, time.Hour))
	n, err := s.DeleteExpired(ctx, t0.Add(30*time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("apagou %d (err %v), esperado 1", n, err)
	}
	if _, err := s.Consume(ctx, "longo", t0.Add(30*time.Minute)); err != nil {
		t.Fatalf("o segredo longo deveria continuar: %v", err)
	}
}

func TestPeekDoesNotConsume(t *testing.T) {
	s, ctx := open(t, 0), context.Background()
	_ = s.Create(ctx, secret("a", 2, time.Hour))
	for range 5 {
		got, err := s.Peek(ctx, "a", t0)
		if err != nil || got.ViewsLeft != 2 {
			t.Fatalf("peek: %+v %v", got, err)
		}
	}
	if _, err := s.Consume(ctx, "a", t0); err != nil {
		t.Fatalf("o peek gastou leituras: %v", err)
	}
	if _, err := s.Peek(ctx, "nada", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := s.Peek(ctx, "a", t0.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expirado: %v", err)
	}
}

func TestDatabaseFileIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissões POSIX não se aplicam ao Windows")
	}
	path := filepath.Join(t.TempDir(), "private.db")
	s, err := OpenSQLite(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Create(context.Background(), secret("a", 1, time.Hour))
	s.Close()
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if info, err := os.Stat(p); err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s legível por outros usuários: %v", filepath.Base(p), info.Mode().Perm())
		}
	}
}

func TestPing(t *testing.T) {
	if err := open(t, 0).Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	s1, _ := OpenSQLite(path, 0)
	_ = s1.Create(context.Background(), secret("a", 1, time.Hour))
	s1.Close()
	s2, err := OpenSQLite(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Consume(context.Background(), "a", t0); err != nil {
		t.Fatalf("segredo perdido ao reabrir: %v", err)
	}
}
