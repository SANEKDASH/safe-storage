package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func openForTest(t *testing.T, path string, out **sql.DB) {
	err := Open(path, out)
	if err != nil {
		t.Fatal(err)
	}
}

// The schema must be re-applicable: the server runs it on every start.
func TestOpenTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	var first, second *sql.DB
	openForTest(t, path, &first)
	defer first.Close()

	openForTest(t, path, &second)
	defer second.Close()
}

// Foreign keys are off by default in SQLite; the DSN pragma must turn them on.
func TestForeignKeysEnforced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	var database *sql.DB
	openForTest(t, path, &database)
	defer database.Close()

	_, err := database.Exec(`
		INSERT INTO files (owner_id, blob_path, size_bytes, kek_key_id, created_at)
		VALUES (999, 'test.blob', 1, ?, 1)
	`, make([]byte, 16))
	if err == nil {
		t.Fatal("inserting a file with a nonexistent owner succeeded")
	}
}

// At most one ACTIVE key per user.
func TestOneActiveKeyPerUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	var database *sql.DB
	openForTest(t, path, &database)
	defer database.Close()

	_, err := database.Exec(`
		INSERT INTO users (login, argon2_salt, auth_key_hash, created_at)
		VALUES ('test-user', ?, ?, 1)
	`, make([]byte, 16), []byte{1})
	if err != nil {
		t.Fatal(err)
	}

	_, err = database.Exec(`
		INSERT INTO user_keys (key_id, user_id, identity_pub, enc_pub, enc_pub_sig, status, created_at)
		VALUES (?, (SELECT id FROM users WHERE login = 'test-user'), ?, ?, ?, 'ACTIVE', 1)
	`, make([]byte, 16), make([]byte, 32), make([]byte, 32), make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}

	_, err = database.Exec(`
		INSERT INTO user_keys (key_id, user_id, identity_pub, enc_pub, enc_pub_sig, status, created_at)
		VALUES (?, (SELECT id FROM users WHERE login = 'test-user'), ?, ?, ?, 'ACTIVE', 1)
	`, append([]byte{1}, make([]byte, 15)...), make([]byte, 32), make([]byte, 32), make([]byte, 64))
	if err == nil {
		t.Fatal("inserting a second active key for the same user succeeded")
	}

	_, err = database.Exec(`
		INSERT INTO user_keys (key_id, user_id, identity_pub, enc_pub, enc_pub_sig, status, created_at)
		VALUES (?, (SELECT id FROM users WHERE login = 'test-user'), ?, ?, ?, 'DEPRECATED', 1)
	`, append([]byte{2}, make([]byte, 15)...), make([]byte, 32), make([]byte, 32), make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}
}
