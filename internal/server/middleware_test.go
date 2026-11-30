package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

// testUser is a registered and logged-in user.
type testUser struct {
	Login   string
	Bundle  crypto.UserKeyBundle
	AuthKey []byte
	Token   string
}

// newUserForTest registers a user with a known key bundle and logs in.
// It repeats some of validRegisterRequest because that helper does not
// hand the bundle back.
func newUserForTest(t *testing.T, s *Server, login string, u *testUser) {
	t.Helper()
	if err := crypto.GenerateUserKeyBundle(&u.Bundle); err != nil {
		t.Fatal(err)
	}

	var sig [ed25519.SignatureSize]byte
	crypto.SignEncPub(&u.Bundle, &sig)

	var randomBytes [crypto.SaltSize + 32]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		t.Fatal(err)
	}
	req := api.RegisterRequest{
		Login:       login,
		Argon2Salt:  randomBytes[:crypto.SaltSize],
		AuthKey:     randomBytes[crypto.SaltSize:],
		KeyID:       u.Bundle.KeyID[:],
		IdentityPub: u.Bundle.IdentityPub,
		EncPub:      u.Bundle.EncPub.Bytes(),
		EncPubSig:   sig[:],
	}
	rec := httptest.NewRecorder()
	postRegister(s, &req, rec)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %q returned %d, want %d: %s", login, rec.Code, http.StatusCreated, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	doRequest(s, http.MethodPost, "/login", "", api.LoginRequest{
		Login:   req.Login,
		AuthKey: req.AuthKey,
	}, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %q returned %d, want %d: %s", login, rec.Code, http.StatusOK, rec.Body.String())
	}
	var response api.LoginResponse
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode login response for %q: %v", login, err)
	}
	u.Token = response.Token
	u.Login = req.Login
	u.AuthKey = req.AuthKey
}

// doRequest sends a JSON request through the real mux. A nil body sends nothing.
func doRequest(s *Server, method string, path string, token string, body any, rec *httptest.ResponseRecorder) {
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	mux := http.NewServeMux()
	s.Routes(mux)
	mux.ServeHTTP(rec, req)
}

func TestAuthMissingToken(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/users/alice/keys", "", nil, rec)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /users/alice/keys returned %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestAuthValidToken(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/users/alice/keys", bob.Token, nil, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /users/alice/keys returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestAuthBadTokens(t *testing.T) {
	s := Server{Secret: []byte("server signing secret")}
	var wrongSecretToken, expiredToken string
	if err := IssueToken([]byte("another signing secret"), 1, 1, time.Minute, &wrongSecretToken); err != nil {
		t.Fatal(err)
	}
	if err := IssueToken(s.Secret, 1, 1, -time.Minute, &expiredToken); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		token string
	}{
		{name: "garbage", token: "garbage"},
		{name: "wrong secret", token: wrongSecretToken},
		{name: "expired", token: expiredToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			doRequest(&s, http.MethodGet, "/users/alice/keys", tt.token, nil, rec)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("GET /users/alice/keys returned %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
			}
		})
	}
}

func TestAuthSessionVersionBumped(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	if _, err := s.DB.ExecContext(t.Context(), "UPDATE users SET session_version = session_version + 1 WHERE login = ?", alice.Login); err != nil {
		t.Fatalf("bump session version for %q: %v", alice.Login, err)
	}

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/users/alice/keys", alice.Token, nil, rec)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /users/alice/keys returned %d, want %d: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestRateLimiterBurst(t *testing.T) {
	var rl rateLimiter
	initRateLimiter(&rl, 1, 3)

	for i, want := range []bool{true, true, true, false} {
		if got := rl.allow("a"); got != want {
			t.Fatalf("allow(%q) call %d = %t, want %t", "a", i+1, got, want)
		}
	}
	if !rl.allow("b") {
		t.Fatal(`allow("b") = false, want true after exhausting the burst for "a"`)
	}
}

func TestRateLimiterCleanup(t *testing.T) {
	var rl rateLimiter
	initRateLimiter(&rl, 1, 3)

	if !rl.allow("a") {
		t.Fatal(`allow("a") = false, want true`)
	}
	time.Sleep(2 * time.Millisecond)
	rl.cleanup(time.Millisecond)
	if got := len(rl.clients); got != 0 {
		t.Fatalf("cleanup left %d clients, want 0", got)
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	var rl rateLimiter
	initRateLimiter(&rl, 1, 2)
	handler := rl.middleware(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("request %d returned %d, want %d", i+1, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Fatal("rate-limited response is missing Retry-After")
		}
	}
	var disabled *rateLimiter
	handler = disabled.middleware(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("request %d with nil limiter returned %d, want %d", i+1, rec.Code, http.StatusNoContent)
		}
	}
}

var _ api.KeyInfo
