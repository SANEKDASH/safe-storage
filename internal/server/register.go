package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

const (
	maxRegisterBody = 4096
	maxLoginLen     = 64
)

type Server struct {
	DB             *sql.DB
	Secret         []byte
	AuthLimiter    *rateLimiter
	KeyLimiter     *rateLimiter
	UploadLimiter  *rateLimiter
	DataDir        string
	MaxUploadBytes int64
}

// Routes registers all handlers. "METHOD /path" patterns need Go 1.22+.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /register", s.AuthLimiter.middleware(s.handleRegister))
	mux.HandleFunc("GET /salt", s.AuthLimiter.middleware(s.handleSalt))
	mux.HandleFunc("POST /login", s.AuthLimiter.middleware(s.handleLogin))

	mux.HandleFunc("GET /users/{login}/keys", s.requireAuth(s.handleUserKeys))
	mux.HandleFunc("GET /keys/{key_id}", s.requireAuth(s.handleKeyByID))
	mux.HandleFunc("GET /crl", s.handleCRL)
	mux.HandleFunc("POST /keys/rotate", s.requireAuth(s.KeyLimiter.middleware(s.handleRotate)))
	mux.HandleFunc("POST /keys/revoke", s.requireAuth(s.KeyLimiter.middleware(s.handleRevoke)))

	mux.HandleFunc("POST /files", s.requireAuth(s.UploadLimiter.middleware(s.handleUpload)))
	mux.HandleFunc("GET /files", s.requireAuth(s.handleListFiles))
	mux.HandleFunc("GET /files/{id}", s.requireAuth(s.handleDownload))
	mux.HandleFunc("POST /files/{id}/access", s.requireAuth(s.UploadLimiter.middleware(s.handleGrant)))
	mux.HandleFunc("GET /access", s.requireAuth(s.handleMyAccess))
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRegisterBody)

	var req api.RegisterRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid registration request", http.StatusBadRequest)
		return
	}

	if len(req.Login) == 0 || len(req.Login) > maxLoginLen ||
		len(req.Argon2Salt) != crypto.SaltSize || len(req.AuthKey) != 32 ||
		len(req.KeyID) != 16 || len(req.IdentityPub) != 32 ||
		len(req.EncPub) != 32 || len(req.EncPubSig) != 64 {
		http.Error(w, "invalid registration request", http.StatusBadRequest)
		return
	}

	keyID := [16]byte(req.KeyID)
	if err := crypto.VerifyEncPub(req.IdentityPub, keyID, req.EncPub, req.EncPubSig); err != nil {
		http.Error(w, "invalid registration request", http.StatusBadRequest)
		return
	}

	authHash := sha256.Sum256(req.AuthKey)

	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	createdAt := time.Now().Unix()
	result, err := tx.ExecContext(ctx, `
		INSERT INTO users (login, argon2_salt, auth_key_hash, created_at)
		VALUES (?, ?, ?, ?)
	`, req.Login, req.Argon2Salt, authHash[:], createdAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	userID, err := result.LastInsertId()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_keys (key_id, user_id, identity_pub, enc_pub, enc_pub_sig, status, created_at)
		VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
	`, keyID[:], userID, req.IdentityPub, req.EncPub, req.EncPubSig, createdAt)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
