package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func userVersion(t *testing.T, path string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func execRaw(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range statements {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNewDatabaseRecordsSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	for range 2 { // criar e reabrir
		s, err := OpenSQLite(path, 0)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		if v := userVersion(t, path); v != 1 {
			t.Fatalf("user_version = %d, esperado 1", v)
		}
	}
}

// Bancos criados antes do user_version (versão 0) continuam abrindo, com os
// segredos que já tinham.
func TestUnversionedDatabaseIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	execRaw(t, path,
		`CREATE TABLE secrets (id TEXT PRIMARY KEY, payload BLOB NOT NULL, expires_at INTEGER NOT NULL,
		   views_left INTEGER NOT NULL CHECK (views_left >= 0), created_at INTEGER NOT NULL) STRICT`,
		`INSERT INTO secrets VALUES ('velho', x'01', 4102444800, 1, 0)`)

	s, err := OpenSQLite(path, 0, WithEvents())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume(context.Background(), "velho", time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if v := userVersion(t, path); v != 1 {
		t.Fatalf("user_version = %d, esperado 1", v)
	}
}

func TestRefusesNewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	execRaw(t, path, `PRAGMA user_version = 2`)

	s, err := OpenSQLite(path, 0, WithEvents())
	if err == nil {
		s.Close()
		t.Fatal("deveria recusar um banco de versão mais nova")
	}
	if v := userVersion(t, path); v != 2 {
		t.Fatalf("user_version foi alterado para %d", v)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("o banco recusado foi alterado: %d objetos, %v", tables, err)
	}
}
