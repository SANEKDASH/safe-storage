package server

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

const (
	maxRotateBody     = 1 << 20
	maxRewrapPerBatch = 1000
	maxRevokeBody     = 1024
)

// decodeKeyID parses 32 hex characters into a 16-byte key id.
func decodeKeyID(s string, out *[16]byte) bool {
	if len(s) != hex.EncodedLen(len(out)) {
		return false
	}
	decoded, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	copy(out[:], decoded)
	return true
}

// GET /users/{login}/keys: the ACTIVE key of a user.
func (s *Server) handleUserKeys(w http.ResponseWriter, r *http.Request) {
	login := r.PathValue("login")
	if len(login) == 0 || len(login) > maxLoginLen {
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}
	var key api.KeyInfo
	err := s.DB.QueryRowContext(r.Context(), `
		SELECT k.key_id, k.identity_pub, k.enc_pub, k.enc_pub_sig, k.status
		FROM user_keys k JOIN users u ON u.id = k.user_id
		WHERE u.login = ? AND k.status = 'ACTIVE'
	`, login).Scan(&key.KeyID, &key.IdentityPub, &key.EncPub, &key.EncPubSig, &key.Status)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(key)
}

// GET /keys/{key_id}: any key by id, with its status.
// Clients use it to fetch a sender's identity key and MUST refuse
// COMPROMISED keys themselves.
func (s *Server) handleKeyByID(w http.ResponseWriter, r *http.Request) {
	var keyID [16]byte
	if !decodeKeyID(r.PathValue("key_id"), &keyID) {
		http.Error(w, "invalid key ID", http.StatusBadRequest)
		return
	}
	var key api.KeyInfo
	err := s.DB.QueryRowContext(r.Context(), `
		SELECT k.key_id, k.identity_pub, k.enc_pub, k.enc_pub_sig, k.status
		FROM user_keys k
		WHERE k.key_id = ?
	`, keyID[:]).Scan(&key.KeyID, &key.IdentityPub, &key.EncPub, &key.EncPubSig, &key.Status)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(key)
}

// GET /crl: key ids of all COMPROMISED keys. Public on purpose.
func (s *Server) handleCRL(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.QueryContext(r.Context(), `
		SELECT key_id FROM user_keys
		WHERE status = 'COMPROMISED'
		ORDER BY created_at
	`)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	response := api.CRLResponse{RevokedKeyIDs: make([][]byte, 0)}
	for rows.Next() {
		var keyID []byte
		if err := rows.Scan(&keyID); err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		response.RevokedKeyIDs = append(response.RevokedKeyIDs, keyID)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

// POST /keys/rotate: planned rotation (6.3 of the spec), all in one transaction.
func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRotateBody)

	var req api.RotateRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		http.Error(w, "invalid rotation request", http.StatusBadRequest)
		return
	}

	if len(req.KeyID) != 16 || len(req.EncPub) != 32 || len(req.EncPubSig) != 64 ||
		len(req.Rewrapped) > maxRewrapPerBatch {
		http.Error(w, "invalid rotation request", http.StatusBadRequest)
		return
	}
	for _, item := range req.Rewrapped {
		if len(item.EphemeralPub) != 32 || len(item.WrapNonce) != 12 ||
			len(item.CipherDEK) != 48 || len(item.Signature) != 64 ||
			!bytes.Equal(item.RecipientKeyID, req.KeyID) || !bytes.Equal(item.SenderKeyID, req.KeyID) {
			http.Error(w, "invalid rotation request", http.StatusBadRequest)
			return
		}
	}

	tx, err := s.DB.Begin()
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	var oldKeyID, storedIdentityPub []byte
	err = tx.QueryRowContext(r.Context(), `
		SELECT key_id, identity_pub FROM user_keys
		WHERE user_id = ? AND status = 'ACTIVE'
	`, userID).Scan(&oldKeyID, &storedIdentityPub)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "no active key", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	newKeyID := [16]byte(req.KeyID)
	if err := crypto.VerifyEncPub(storedIdentityPub, newKeyID, req.EncPub, req.EncPubSig); err != nil {
		http.Error(w, "invalid rotation request", http.StatusBadRequest)
		return
	}

	if _, err := tx.ExecContext(r.Context(), `
		UPDATE user_keys SET status = 'DEPRECATED' WHERE key_id = ?
	`, oldKeyID); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	result, err := tx.ExecContext(r.Context(), `
		INSERT INTO user_keys (key_id, user_id, identity_pub, enc_pub, enc_pub_sig, status, created_at)
		VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)
		ON CONFLICT (key_id) DO NOTHING
	`, req.KeyID, userID, storedIdentityPub, req.EncPub, req.EncPubSig, time.Now().Unix())
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if inserted == 0 {
		http.Error(w, "key ID already exists", http.StatusConflict)
		return
	}

	if len(req.Rewrapped) > 0 {
		stmt, err := tx.PrepareContext(r.Context(), `
			UPDATE file_access
			SET recipient_key_id = ?, ephemeral_pub = ?, wrap_nonce = ?,
			    cipher_dek = ?, signature = ?, sender_key_id = ?
			WHERE file_id = ? AND user_id = ? AND recipient_key_id = ?
		`)
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		defer stmt.Close()

		for _, item := range req.Rewrapped {
			result, err := stmt.ExecContext(r.Context(), item.RecipientKeyID, item.EphemeralPub,
				item.WrapNonce, item.CipherDEK, item.Signature, item.SenderKeyID, item.FileID, userID, oldKeyID)
			if err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			updated, err := result.RowsAffected()
			if err != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			if updated != 1 {
				http.Error(w, "invalid rotation request", http.StatusBadRequest)
				return
			}
		}
	}

	if err := tx.Commit(); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// POST /keys/revoke: emergency revocation (6.4 of the spec, server side).
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRevokeBody)

	var req api.RevokeRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || len(req.KeyID) != 16 {
		http.Error(w, "invalid revocation request", http.StatusBadRequest)
		return
	}

	tx, err := s.DB.Begin()
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(r.Context(), `
		UPDATE user_keys SET status = 'COMPROMISED'
		WHERE key_id = ? AND user_id = ? AND status IN ('ACTIVE', 'DEPRECATED')
	`, req.KeyID, userID)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	updated, err := result.RowsAffected()
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if updated == 0 {
		http.NotFound(w, r)
		return
	}

	if _, err := tx.ExecContext(r.Context(), `
		UPDATE users SET session_version = session_version + 1 WHERE id = ?
	`, userID); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
