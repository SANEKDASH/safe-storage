package server

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
	"safe-storage/internal/db"
)

func newServerForTest(t *testing.T, out *Server) {
	var database *sql.DB
	err := db.Open(filepath.Join(t.TempDir(), "test.db"), &database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })

	out.DB = database
}

// validRegisterRequest fills out with a request that must be accepted.
func validRegisterRequest(t *testing.T, login string, out *api.RegisterRequest) {
	var bundle crypto.UserKeyBundle
	err := crypto.GenerateUserKeyBundle(&bundle)
	if err != nil {
		t.Fatal(err)
	}

	var sig [64]byte
	crypto.SignEncPub(&bundle, &sig)

	salt := make([]byte, crypto.SaltSize)
	authKey := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(authKey); err != nil {
		t.Fatal(err)
	}

	out.Login = login
	out.Argon2Salt = salt
	out.AuthKey = authKey
	out.KeyID = bundle.KeyID[:]
	out.IdentityPub = bundle.IdentityPub
	out.EncPub = bundle.EncPub.Bytes()
	out.EncPubSig = sig[:]
}

func postRegister(s *Server, req *api.RegisterRequest, rec *httptest.ResponseRecorder) {
	body, _ := json.Marshal(req)
	httpReq := httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(body))

	mux := http.NewServeMux()
	s.Routes(mux)
	mux.ServeHTTP(rec, httpReq)
}

func TestRegisterSuccess(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	var req api.RegisterRequest
	validRegisterRequest(t, "alice", &req)

	rec := httptest.NewRecorder()
	postRegister(&s, &req, rec)

	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, want 201", rec.Code)
	}
	var userID int64
	var hash []byte
	if err := s.DB.QueryRow("SELECT id, auth_key_hash FROM users WHERE login = ?", req.Login).Scan(&userID, &hash); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(hash, req.AuthKey) {
		t.Fatal("registration stored the raw auth key")
	}
	var keys, active int
	if err := s.DB.QueryRow("SELECT count(*), count(CASE WHEN status = 'ACTIVE' THEN 1 END) FROM user_keys WHERE user_id = ?", userID).Scan(&keys, &active); err != nil {
		t.Fatal(err)
	}
	if keys != 1 || active != 1 {
		t.Fatalf("registered user has %d keys and %d active keys, want one active key", keys, active)
	}
}

func TestRegisterDuplicateLogin(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var req api.RegisterRequest
	registerForTest(t, &s, "alice", &req)
	validRegisterRequest(t, "alice", &req)
	rec := httptest.NewRecorder()
	postRegister(&s, &req, rec)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate registration status = %d, want 409", rec.Code)
	}
}

func TestRegisterBadKeySignature(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var req api.RegisterRequest
	validRegisterRequest(t, "alice", &req)
	req.EncPubSig[0] ^= 1
	expectBadRegistration(t, &s, &req)

	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM users").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("found %d users after rejected registration", count)
	}
}

func TestRegisterBadLengths(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	tests := []struct {
		name   string
		mutate func(*api.RegisterRequest)
	}{
		{"short salt", func(req *api.RegisterRequest) { req.Argon2Salt = req.Argon2Salt[:15] }},
		{"short auth key", func(req *api.RegisterRequest) { req.AuthKey = req.AuthKey[:31] }},
		{"short key id", func(req *api.RegisterRequest) { req.KeyID = req.KeyID[:15] }},
		{"empty login", func(req *api.RegisterRequest) { req.Login = "" }},
		{"long login", func(req *api.RegisterRequest) { req.Login = strings.Repeat("a", maxLoginLen+1) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var req api.RegisterRequest
			validRegisterRequest(t, "alice", &req)
			tt.mutate(&req)
			expectBadRegistration(t, &s, &req)
		})
	}
}

func TestRegisterBodyTooLarge(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var req api.RegisterRequest
	validRegisterRequest(t, strings.Repeat("a", maxRegisterBody+1), &req)
	expectBadRegistration(t, &s, &req)
}

func expectBadRegistration(t *testing.T, s *Server, req *api.RegisterRequest) {
	t.Helper()
	rec := httptest.NewRecorder()
	postRegister(s, req, rec)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("register status = %d, want 400", rec.Code)
	}
}
