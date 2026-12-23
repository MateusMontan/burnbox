package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"time"
)

// Outbox de webhooks (docs/API.md): o aviso é gravado NA MESMA TRANSAÇÃO da
// mudança no segredo, então os dois acontecem ou nenhum acontece. A entrega é
// feita depois, por internal/webhook. A tabela nunca guarda id, conteúdo ou
// chave: só o ref e o correlation_id.

// Tipos de evento.
const (
	EventCreated   = "secret.created"
	EventConsumed  = "secret.consumed"
	EventExhausted = "secret.exhausted"
	EventExpired   = "secret.expired"
)

// failedRetention é por quanto tempo um aviso que desistiu fica guardado.
const failedRetention = 7 * 24 * time.Hour

const outboxSchema = `
CREATE TABLE IF NOT EXISTS webhook_outbox (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id        TEXT    NOT NULL UNIQUE,
  type            TEXT    NOT NULL,
  occurred_at     INTEGER NOT NULL,
  ref             TEXT    NOT NULL,
  correlation_id  TEXT    NOT NULL,
  views_remaining INTEGER NOT NULL,
  attempts        INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  failed          INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX IF NOT EXISTS webhook_outbox_due ON webhook_outbox(failed, next_attempt_at);
`

// Event é um aviso esperando entrega.
type Event struct {
	RowID          int64
	ID             string // UUID; o receptor usa para ignorar repetições
	Type           string
	OccurredAt     time.Time
	Ref            string
	CorrelationID  string
	ViewsRemaining int
	Attempts       int // tentativas que já falharam
}

// Option ajusta o armazenamento.
type Option func(*SQLite)

// WithEvents grava os avisos na outbox. Sem ela nada é registrado.
func WithEvents() Option { return func(s *SQLite) { s.events = true } }

// emit grava um aviso dentro de tx. Segredo sem ref (criado com os webhooks
// desligados) não gera aviso.
func (s *SQLite) emit(ctx context.Context, tx *sql.Tx, typ string, sec Secret, at time.Time) error {
	if !s.events || sec.Ref == "" {
		return nil
	}
	id, err := newUUID()
	if err != nil {
		return fmt.Errorf("store: event id: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO webhook_outbox (event_id, type, occurred_at, ref, correlation_id, views_remaining, next_attempt_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, typ, at.Unix(), sec.Ref, sec.CorrelationID, sec.ViewsLeft, at.Unix())
	if err != nil {
		return fmt.Errorf("store: outbox: %w", err)
	}
	return nil
}

// DueEvents devolve os avisos cuja hora de tentar já chegou, do mais antigo.
func (s *SQLite) DueEvents(ctx context.Context, now time.Time, limit int) ([]Event, error) {
	if !s.events {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, event_id, type, occurred_at, ref, correlation_id, views_remaining, attempts
		   FROM webhook_outbox WHERE failed = 0 AND next_attempt_at <= ? ORDER BY id LIMIT ?`,
		now.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("store: due events: %w", err)
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.RowID, &e.ID, &e.Type, &at, &e.Ref, &e.CorrelationID, &e.ViewsRemaining, &e.Attempts); err != nil {
			return nil, fmt.Errorf("store: due events: %w", err)
		}
		e.OccurredAt = time.Unix(at, 0).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// EventDelivered apaga um aviso entregue.
func (s *SQLite) EventDelivered(ctx context.Context, rowID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE id = ?`, rowID)
	return err
}

// EventFailed conta uma falha e marca quando tentar de novo, ou desiste.
func (s *SQLite) EventFailed(ctx context.Context, rowID int64, next time.Time, giveUp bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE webhook_outbox SET attempts = attempts + 1, next_attempt_at = ?, failed = ? WHERE id = ?`,
		next.Unix(), giveUp, rowID)
	return err
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40 // versão 4
	b[8] = b[8]&0x3f | 0x80 // variante RFC 9562
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// addColumns completa um banco criado por uma versão anterior.
func addColumns(db *sql.DB) error {
	for _, col := range []string{"ref", "correlation_id"} {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('secrets') WHERE name = ?`, col).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			// col vem da lista fixa acima, nunca de fora.
			if _, err := db.Exec(`ALTER TABLE secrets ADD COLUMN ` + col + ` TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
	}
	return nil
}
