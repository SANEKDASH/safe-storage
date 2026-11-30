package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

const (
	defaultMaxUpload = 64 << 20
	maxGrantBody     = 1 << 16
	maxGrantsPerCall = 100
	minContainerSize = crypto.FileHeaderSize + 16 // header + empty payload + GCM tag
)

func (s *Server) maxUpload() int64 {
	if s.MaxUploadBytes > 0 {
		return s.MaxUploadBytes
	}
	return defaultMaxUpload
}

func newBlobName(out *string) error {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	*out = hex.EncodeToString(random[:])
	return nil
}

func parseContainerHeader(head []byte, kekID *[16]byte) bool {
	if len(head) != crypto.FileHeaderSize || string(head[:4]) != crypto.FileHeaderMagicBytes ||
		head[4] != crypto.FileHeaderProtoVersion {
		return false
	}
	copy(kekID[:], head[5:21])
	return true
}

func parseFileID(r *http.Request, out *int64) bool {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return false
	}
	*out = id
	return true
}

func writeUploadReadError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		http.Error(w, "upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid container", http.StatusBadRequest)
}

// POST /files streams an encrypted container to disk.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.maxUpload())

	var head [crypto.FileHeaderSize]byte
	if _, err := io.ReadFull(r.Body, head[:]); err != nil {
		writeUploadReadError(w, err)
		return
	}
	var kekID [16]byte
	if !parseContainerHeader(head[:], &kekID) {
		http.Error(w, "invalid container", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	var present int
	err := s.DB.QueryRowContext(ctx,
		"SELECT 1 FROM user_keys WHERE key_id = ? AND user_id = ? AND status = 'ACTIVE'",
		kekID[:], userID).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "invalid container key", http.StatusBadRequest)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var name string
	if err := newBlobName(&name); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	path := filepath.Join(s.DataDir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
			os.Remove(path)
		}
	}()

	if _, err := f.Write(head[:]); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	n, err := io.Copy(f, r.Body)
	if err != nil {
		writeUploadReadError(w, err)
		return
	}
	total := int64(len(head)) + n
	if total < minContainerSize {
		http.Error(w, "invalid container", http.StatusBadRequest)
		return
	}
	if err := f.Close(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	var response api.UploadResponse
	err = s.DB.QueryRowContext(ctx, `
		INSERT INTO files (owner_id, blob_path, size_bytes, kek_key_id, created_at)
		VALUES (?, ?, ?, ?, ?) RETURNING id
	`, userID, name, total, kekID[:], time.Now().Unix()).Scan(&response.FileID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	keep = true
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(response)
}

// POST /files/{id}/access adds envelopes in one transaction.
func (s *Server) handleGrant(w http.ResponseWriter, r *http.Request) {
	var userID, fileID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}
	if !parseFileID(r, &fileID) {
		http.Error(w, "invalid file id", http.StatusBadRequest)
		return
	}

	var req api.GrantRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGrantBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || len(req.Grants) == 0 || len(req.Grants) > maxGrantsPerCall {
		http.Error(w, "invalid grant request", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		http.Error(w, "invalid grant request", http.StatusBadRequest)
		return
	}
	for _, grant := range req.Grants {
		if len(grant.RecipientKeyID) != 16 || len(grant.SenderKeyID) != 16 ||
			len(grant.EphemeralPub) != 32 || len(grant.WrapNonce) != 12 ||
			len(grant.CipherDEK) != 48 || len(grant.Signature) != 64 {
			http.Error(w, "invalid grant request", http.StatusBadRequest)
			return
		}
	}

	ctx := r.Context()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	var ownerID int64
	err = tx.QueryRowContext(ctx, "SELECT owner_id FROM files WHERE id = ?", fileID).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ownerID != userID) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	for _, grant := range req.Grants {
		var recipientID, senderID int64
		err := tx.QueryRowContext(ctx,
			"SELECT user_id FROM user_keys WHERE key_id = ? AND status = 'ACTIVE'",
			grant.RecipientKeyID).Scan(&recipientID)
		if err == nil {
			err = tx.QueryRowContext(ctx,
				"SELECT user_id FROM user_keys WHERE key_id = ? AND user_id = ? AND status = 'ACTIVE'",
				grant.SenderKeyID, userID).Scan(&senderID)
		}
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "invalid grant key", http.StatusBadRequest)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		result, err := tx.ExecContext(ctx, `
			INSERT INTO file_access (file_id, user_id, recipient_key_id, ephemeral_pub,
				wrap_nonce, cipher_dek, signature, sender_key_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (file_id, user_id) DO NOTHING
		`, fileID, recipientID, grant.RecipientKeyID, grant.EphemeralPub,
			grant.WrapNonce, grant.CipherDEK, grant.Signature, grant.SenderKeyID)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		affected, err := result.RowsAffected()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if affected == 0 {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}
	rows, err := s.DB.QueryContext(r.Context(), `
		SELECT f.id, u.login, f.size_bytes, f.created_at
		FROM files f
		JOIN file_access a ON a.file_id = f.id
		JOIN users u ON u.id = f.owner_id
		WHERE a.user_id = ? ORDER BY f.id
	`, userID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	files := make([]api.FileInfo, 0)
	for rows.Next() {
		var file api.FileInfo
		if err := rows.Scan(&file.FileID, &file.OwnerLogin, &file.SizeBytes, &file.CreatedAt); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		files = append(files, file)
	}
	if err := rows.Err(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.FileListResponse{Files: files})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	var userID, fileID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}
	if !parseFileID(r, &fileID) {
		http.Error(w, "invalid file id", http.StatusBadRequest)
		return
	}

	var blobPath string
	err := s.DB.QueryRowContext(r.Context(), `
		SELECT f.blob_path FROM files f JOIN file_access a ON a.file_id = f.id
		WHERE f.id = ? AND a.user_id = ?
	`, fileID, userID).Scan(&blobPath)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	file, err := os.Open(filepath.Join(s.DataDir, blobPath))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", time.Time{}, file)
}

func (s *Server) handleMyAccess(w http.ResponseWriter, r *http.Request) {
	var userID int64
	if !userIDFromRequest(r, &userID) {
		writeUnauthorized(w)
		return
	}

	query := `SELECT file_id, recipient_key_id, sender_key_id, ephemeral_pub, wrap_nonce,
		cipher_dek, signature FROM file_access WHERE user_id = ?`
	args := []any{userID}
	filters := r.URL.Query()
	if filters.Has("key_id") {
		var keyID [16]byte
		if !decodeKeyID(filters.Get("key_id"), &keyID) {
			http.Error(w, "invalid key id", http.StatusBadRequest)
			return
		}
		query += " AND recipient_key_id = ?"
		args = append(args, keyID[:])
	}
	if filters.Has("file_id") {
		fileID, err := strconv.ParseInt(filters.Get("file_id"), 10, 64)
		if err != nil || fileID <= 0 {
			http.Error(w, "invalid file id", http.StatusBadRequest)
			return
		}
		query += " AND file_id = ?"
		args = append(args, fileID)
	}
	query += " ORDER BY file_id LIMIT ?"
	args = append(args, maxRewrapPerBatch)
	rows, err := s.DB.QueryContext(r.Context(), query, args...)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	items := make([]api.AccessItem, 0)
	for rows.Next() {
		var item api.AccessItem
		if err := rows.Scan(&item.FileID, &item.RecipientKeyID, &item.SenderKeyID,
			&item.EphemeralPub, &item.WrapNonce, &item.CipherDEK, &item.Signature); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.AccessResponse{Items: items})
}
