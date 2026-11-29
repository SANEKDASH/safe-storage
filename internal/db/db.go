package db

import (
	"database/sql"
	_ "embed"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

// Open opens (or creates) the SQLite database at path and applies the schema.
// The result is returned through out, same style as in internal/crypto.
func Open(path string, out **sql.DB) error {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return err
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return err
	}
	*out = db
	return nil
}
