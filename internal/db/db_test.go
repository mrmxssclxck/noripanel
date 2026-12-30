package db

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenCreatesSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nori.db")
	d, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	tables := []string{
		"admins", "settings", "user_groups", "users", "inbounds",
		"traffic_logs", "certificates", "nodes", "schema_migrations",
	}
	for _, table := range tables {
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil {
			t.Fatalf("query %s: %v", table, err)
		}
		if n != 1 {
			t.Errorf("table %s is missing", table)
		}
	}
	d.Close()

	if runtime.GOOS == "linux" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("db permissions = %o, want 0600", perm)
		}
	}

	// Reopening must be idempotent (migrations are recorded).
	d2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer d2.Close()
	var applied int
	if err := d2.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != len(migrations) {
		t.Errorf("applied migrations = %d, want %d", applied, len(migrations))
	}
}
