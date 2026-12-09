package postgres

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func TestEmbeddedMigrations_ContainInitSchema(t *testing.T) {
	raw, err := migrationFiles.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatalf("failed to read embedded 0001_init.sql: %v", err)
	}
	sqlText := string(raw)
	for _, table := range []string{"users", "groups", "user_groups", "apps", "policies", "sessions", "audit_logs"} {
		if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("expected migration to define table %s", table)
		}
	}
}

func TestMapPGError(t *testing.T) {
	if mapPGError(nil) != nil {
		t.Fatalf("expected nil for nil error")
	}
	if err := mapPGError(pgx.ErrNoRows); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := mapPGError(&pgconn.PgError{Code: "23505", Detail: "dup"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if err := mapPGError(&pgconn.PgError{Code: "23503", Message: "fk"}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
}
