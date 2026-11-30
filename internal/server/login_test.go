package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"safe-storage/internal/api"
)

// registerForTest registers a user and writes the request it used to out.
func registerForTest(t *testing.T, s *Server, login string, out *api.RegisterRequest) {
	t.Helper()

	validRegisterRequest(t, login, out)
	rec := httptest.NewRecorder()
	postRegister(s, out, rec)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %q: got status %d, want %d", login, rec.Code, http.StatusCreated)
	}
}

func TestSaltKnownUser(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	var req api.RegisterRequest
	registerForTest(t, &s, "alice", &req)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/salt?login=alice", "", nil, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /salt?login=alice returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp api.SaltResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode salt response: %v", err)
	}
	if !bytes.Equal(resp.Salt, req.Argon2Salt) {
		t.Fatalf("got salt %x, want %x", resp.Salt, req.Argon2Salt)
	}
}

func TestSaltUnknownUser(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	paths := [...]string{"/salt?login=ghost", "/salt?login=ghost", "/salt?login=ghost2"}
	var salts [len(paths)][]byte
	for i, path := range paths {
		rec := httptest.NewRecorder()
		doRequest(&s, http.MethodGet, path, "", nil, rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: GET %s returned %d, want %d: %s", i+1, path, rec.Code, http.StatusOK, rec.Body.String())
		}

		var resp api.SaltResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("request %d: decode salt response: %v", i+1, err)
		}
		if len(resp.Salt) != 16 {
			t.Fatalf("request %d: got %d salt bytes, want 16", i+1, len(resp.Salt))
		}
		salts[i] = resp.Salt
	}
	if !bytes.Equal(salts[0], salts[1]) {
		t.Fatalf("salt changed between requests: %x and %x", salts[0], salts[1])
	}

	if bytes.Equal(salts[0], salts[2]) {
		t.Fatalf("ghost and ghost2 returned the same salt: %x", salts[0])
	}
}

func TestLoginSuccess(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	s.Secret = []byte("0123456789abcdef0123456789abcdef")

	var req api.RegisterRequest
	registerForTest(t, &s, "alice", &req)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/login", "", &api.LoginRequest{
		Login:   req.Login,
		AuthKey: req.AuthKey,
	}, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /login returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp api.LoginResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}

	var userID, sessionVersion int64
	if err := ParseToken(s.Secret, resp.Token, &userID, &sessionVersion); err != nil {
		t.Fatalf("ParseToken: %v", err)
	}

	var wantUserID int64
	if err := s.DB.QueryRow("SELECT id FROM users WHERE login = ?", req.Login).Scan(&wantUserID); err != nil {
		t.Fatalf("query user ID: %v", err)
	}
	if userID != wantUserID {
		t.Fatalf("token user ID = %d, want %d", userID, wantUserID)
	}
	if sessionVersion != 0 {
		t.Fatalf("token session version = %d, want 0", sessionVersion)
	}
}

func TestLoginWrongAuthKey(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	var req api.RegisterRequest
	registerForTest(t, &s, "alice", &req)
	req.AuthKey[0] ^= 1

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/login", "", &api.LoginRequest{
		Login:   req.Login,
		AuthKey: req.AuthKey,
	}, rec)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /login returned %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestLoginUnknownUser(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/login", "", &api.LoginRequest{
		Login:   "ghost",
		AuthKey: make([]byte, 32),
	}, rec)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /login returned %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}

	var req api.RegisterRequest
	registerForTest(t, &s, "alice", &req)
	req.AuthKey[0] ^= 1

	wrongKey := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/login", "", &api.LoginRequest{
		Login:   req.Login,
		AuthKey: req.AuthKey,
	}, wrongKey)
	if wrongKey.Code != http.StatusUnauthorized {
		t.Fatalf("POST /login with wrong auth key returned %d, want %d: %s", wrongKey.Code, http.StatusUnauthorized, wrongKey.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), wrongKey.Body.Bytes()) {
		t.Fatalf("unknown-user response body = %q, want wrong-auth-key response body %q", rec.Body.Bytes(), wrongKey.Body.Bytes())
	}
}

func TestLoginBadInput(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	mux := http.NewServeMux()
	s.Routes(mux)

	const validKey = `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`
	const shortKey = `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="`
	tests := []struct {
		name string
		body string
	}{
		{"empty login", `{"login":"","auth_key":` + validKey + `}`},
		{"31-byte auth key", `{"login":"alice","auth_key":` + shortKey + `}`},
		{"unknown field", `{"login":"alice","auth_key":` + validKey + `,"extra":true}`},
		{"oversized body", strings.Repeat(" ", maxLoginBody) + `{"login":"alice","auth_key":` + validKey + `}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(tt.body))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST /login returned %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestTokenInvalidatedBySessionVersion(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	s.Secret = []byte("0123456789abcdef0123456789abcdef")

	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	if _, err := s.DB.ExecContext(t.Context(), "UPDATE users SET session_version = session_version + 1 WHERE login = ?", alice.Login); err != nil {
		t.Fatalf("bump session version for %q: %v", alice.Login, err)
	}

	var userID, tokenVersion int64
	if err := ParseToken(s.Secret, alice.Token, &userID, &tokenVersion); err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	var dbVersion int64
	if err := s.DB.QueryRowContext(t.Context(), "SELECT session_version FROM users WHERE id = ?", userID).Scan(&dbVersion); err != nil {
		t.Fatalf("query session version: %v", err)
	}
	if dbVersion != tokenVersion+1 {
		t.Fatalf("database session version = %d, want %d after bumping token version %d", dbVersion, tokenVersion+1, tokenVersion)
	}
}
