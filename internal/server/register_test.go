package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	// TODO: fill salt and authKey with random bytes (crypto/rand, rand.Read).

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

	// TODO: expect rec.Code == http.StatusCreated.
	// TODO: query the DB: one row in users with login 'alice', one row in user_keys
	//       with status 'ACTIVE'. Check that auth_key_hash differs from req.AuthKey.
}

func TestRegisterDuplicateLogin(t *testing.T) {
	// TODO: register "alice" twice (second request needs a fresh bundle,
	//       so call validRegisterRequest again). Expect 201, then 409.
}

func TestRegisterBadKeySignature(t *testing.T) {
	// TODO: valid request, flip a bit in EncPubSig, expect 400.
	// TODO: check that nothing was inserted (count rows in users).
}

func TestRegisterBadLengths(t *testing.T) {
	// TODO: table of mutations (short salt, short auth key, short key id,
	//       empty login, login longer than maxLoginLen). Each must give 400.
	//       Use a loop; body in braces, one statement per line.
}

func TestRegisterBodyTooLarge(t *testing.T) {
	// TODO: valid request with a login of maxRegisterBody+1 bytes. Expect 400.
}
