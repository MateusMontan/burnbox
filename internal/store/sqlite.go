package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite" // driver SQLite em Go puro (sem CGO)
)

const schema = `
CREATE TABLE IF NOT EXISTS secrets (
  id         TEXT    PRIMARY KEY,
  payload    BLOB    NOT NULL,
  expires_at INTEGER NOT NULL,
  views_left INTEGER NOT NULL CHECK (views_left >= 0),
  created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS secrets_expires_at ON secrets(expires_at);
`

// schemaVersion vai em PRAGMA user_version. Aumente ao mudar o schema. Bancos
// anteriores a esse registro têm versão 0 e são completados na abertura.
const schemaVersion = 1

// SQLite implementa Store sobre um arquivo SQLite.
type SQLite struct {
	db       *sql.DB
	maxTotal int64 // bytes; 0 = sem cota
	events   bool  // grava a outbox de webhooks
}

// OpenSQLite abre (e cria, se preciso) o banco em path.
// maxTotalBytes limita a soma dos payloads guardados (0 desliga a cota).
func OpenSQLite(path string, maxTotalBytes int64, opts ...Option) (*SQLite, error) {
	// secure_delete: sobrescreve com zeros o que for apagado.
	// WAL: melhor desempenho; busy_timeout: espera em vez de falhar sob contenção.
	// Cria o arquivo com permissão 0600 ANTES de o SQLite o criar (com a
	// permissão padrão, que costuma ser 0644). Mesmo só guardando texto
	// cifrado, ids, validades e tamanhos não devem ser legíveis por outros
	// usuários da máquina. Os arquivos -wal e -shm herdam essa permissão.
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil { // #nosec G304 -- caminho vem da configuração do operador
		_ = f.Close()
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=secure_delete(ON)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// Uma única conexão serializa as escritas: simples e correto para este
	// volume, e torna o consumo atômico trivial de raciocinar.
	db.SetMaxOpenConns(1)

	// Antes de qualquer mudança no schema: um banco de uma versão mais nova
	// pode ter regras que este binário desconhece.
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: schema version: %w", err)
	}
	if version > schemaVersion {
		_ = db.Close()
		return nil, fmt.Errorf("store: o banco usa o schema %d e este binário só conhece até o %d; use uma versão mais nova do burnboxd", version, schemaVersion)
	}

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	if err := addColumns(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	s := &SQLite{db: db, maxTotal: maxTotalBytes}
	for _, o := range opts {
		o(s)
	}
	if s.events {
		if _, err := db.Exec(outboxSchema); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: migrate: %w", err)
		}
	}
	// Só depois de tudo aplicado: se falhar no meio, a próxima abertura repete.
	if version < schemaVersion {
		if _, err := db.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: migrate: %w", err)
		}
	}
	return s, nil
}

func (s *SQLite) Create(ctx context.Context, sec Secret) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()

	if s.maxTotal > 0 {
		var total int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM secrets`).Scan(&total); err != nil {
			return fmt.Errorf("store: quota: %w", err)
		}
		if total+int64(len(sec.Payload)) > s.maxTotal {
			return ErrQuotaExceeded
		}
	}

	_, err = tx.ExecContext(ctx,
		`INSERT INTO secrets (id, payload, expires_at, views_left, created_at, ref, correlation_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sec.ID, sec.Payload, sec.ExpiresAt.Unix(), sec.ViewsLeft, sec.CreatedAt.Unix(), sec.Ref, sec.CorrelationID)
	if err != nil {
		return fmt.Errorf("store: insert: %w", err)
	}
	if err := s.emit(ctx, tx, EventCreated, sec, sec.CreatedAt); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

func (s *SQLite) Consume(ctx context.Context, id string, now time.Time) (Secret, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Secret{}, fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()

	// Um único UPDATE ... RETURNING decide quem leva a leitura: duas
	// requisições simultâneas nunca recebem o mesmo "slot".
	sec := Secret{ID: id}
	var expires int64
	err = tx.QueryRowContext(ctx,
		`UPDATE secrets SET views_left = views_left - 1
		  WHERE id = ? AND expires_at > ? AND views_left > 0
		  RETURNING payload, views_left, expires_at, ref, correlation_id`,
		id, now.Unix()).Scan(&sec.Payload, &sec.ViewsLeft, &expires, &sec.Ref, &sec.CorrelationID)
	if errors.Is(err, sql.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, fmt.Errorf("store: consume: %w", err)
	}
	sec.ExpiresAt = time.Unix(expires, 0).UTC()

	if sec.ViewsLeft == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE id = ?`, id); err != nil {
			return Secret{}, fmt.Errorf("store: delete: %w", err)
		}
	}
	if err := s.emit(ctx, tx, EventConsumed, sec, now); err != nil {
		return Secret{}, err
	}
	if sec.ViewsLeft == 0 {
		if err := s.emit(ctx, tx, EventExhausted, sec, now); err != nil {
			return Secret{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Secret{}, fmt.Errorf("store: commit: %w", err)
	}
	return sec, nil
}

func (s *SQLite) Peek(ctx context.Context, id string, now time.Time) (Secret, error) {
	sec := Secret{ID: id}
	var expires int64
	err := s.db.QueryRowContext(ctx,
		`SELECT payload, views_left, expires_at FROM secrets
		  WHERE id = ? AND expires_at > ? AND views_left > 0`,
		id, now.Unix()).Scan(&sec.Payload, &sec.ViewsLeft, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, fmt.Errorf("store: peek: %w", err)
	}
	sec.ExpiresAt = time.Unix(expires, 0).UTC()
	return sec, nil
}

func (s *SQLite) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()

	if s.events {
		if err := s.emitExpired(ctx, tx, now); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_outbox WHERE failed = 1 AND occurred_at <= ?`,
			now.Add(-failedRetention).Unix()); err != nil {
			return 0, fmt.Errorf("store: outbox: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("store: delete expired: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit: %w", err)
	}
	return n, nil
}

// emitExpired avisa sobre cada segredo vencido que ainda tinha leituras.
func (s *SQLite) emitExpired(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT views_left, ref, correlation_id FROM secrets WHERE expires_at <= ? AND ref <> ''`, now.Unix())
	if err != nil {
		return fmt.Errorf("store: expired: %w", err)
	}
	defer rows.Close()
	var expired []Secret
	for rows.Next() {
		var sec Secret
		if err := rows.Scan(&sec.ViewsLeft, &sec.Ref, &sec.CorrelationID); err != nil {
			return fmt.Errorf("store: expired: %w", err)
		}
		expired = append(expired, sec)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("store: expired: %w", err)
	}
	for _, sec := range expired {
		if err := s.emit(ctx, tx, EventExpired, sec, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *SQLite) Close() error {
	// Tenta consolidar o WAL antes de fechar; falha aqui não é crítica.
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}
