package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

const (
	maxLoginBody = 1024
	sessionTTL   = time.Hour
)

var dummyStoredHash = sha256.Sum256(make([]byte, 32))

// fakeSalt derives a stable, unpredictable salt for logins that do not exist,
// so GET /salt does not reveal which logins are registered.
func fakeSalt(secret []byte, login string, out *[crypto.SaltSize]byte) {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("sfs-fake-salt-v1"))
	mac.Write([]byte(login))
	var digest [sha256.Size]byte
	copy(out[:], mac.Sum(digest[:0])[:crypto.SaltSize])
}

// GET /salt?login=...
func (s *Server) handleSalt(w http.ResponseWriter, r *http.Request) {
	login := r.URL.Query().Get("login")
	if len(login) == 0 || len(login) > maxLoginLen {
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}

	var salt []byte
	err := s.DB.QueryRowContext(r.Context(), "SELECT argon2_salt FROM users WHERE login = ?", login).Scan(&salt)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		var fallback [crypto.SaltSize]byte
		fakeSalt(s.Secret, login, &fallback)
		salt = fallback[:]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.SaltResponse{Salt: salt})
}

// POST /login
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
	var req api.LoginRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}
	if len(req.Login) == 0 || len(req.Login) > maxLoginLen || len(req.AuthKey) != 32 {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}

	var id, sessionVersion int64
	var storedHash []byte
	err := s.DB.QueryRowContext(r.Context(), "SELECT id, auth_key_hash, session_version FROM users WHERE login = ?", req.Login).
		Scan(&id, &storedHash, &sessionVersion)
	userMissing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !userMissing {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if userMissing {
		storedHash = dummyStoredHash[:]
	}

	got := sha256.Sum256(req.AuthKey)
	ok := subtle.ConstantTimeCompare(got[:], storedHash) == 1
	if userMissing || !ok {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	var token string
	if err := IssueToken(s.Secret, id, sessionVersion, sessionTTL, &token); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(api.LoginResponse{Token: token})

	// Never log the request body, the Auth_Key or the token.
}

var _ = errors.Is
var _ sql.NullString
var _ = http.StatusOK
