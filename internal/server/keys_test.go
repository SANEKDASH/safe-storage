package server

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

// insertAccessForTest creates a file owned by ownerID and a file_access row for
// userID bound to keyID, with filler bytes of the right sizes. Files have no
// upload endpoint yet, so tests write rows directly.
func insertAccessForTest(t *testing.T, s *Server, ownerID, userID int64, keyID []byte, out *int64) {
	t.Helper()

	var fileID int64
	err := s.DB.QueryRow(`
		INSERT INTO files (owner_id, blob_path, size_bytes, kek_key_id, created_at)
		VALUES (?, 'test.blob', 1, zeroblob(16), 1)
		RETURNING id
	`, ownerID).Scan(&fileID)
	if err != nil {
		t.Fatalf("insert file: %v", err)
	}

	_, err = s.DB.Exec(`
		INSERT INTO file_access (file_id, user_id, recipient_key_id, ephemeral_pub, wrap_nonce, cipher_dek, signature, sender_key_id)
		VALUES (?, ?, ?, zeroblob(32), zeroblob(12), zeroblob(48), zeroblob(64), ?)
	`, fileID, userID, keyID, keyID)
	if err != nil {
		t.Fatalf("insert file access: %v", err)
	}
	*out = fileID
}

func TestGetUserKeys(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)

	tests := []struct {
		name   string
		path   string
		token  string
		status int
	}{
		{"alice's key", "/users/alice/keys", bob.Token, http.StatusOK},
		{"unknown login", "/users/unknown/keys", bob.Token, http.StatusNotFound},
		{"missing token", "/users/alice/keys", "", http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			doRequest(&s, http.MethodGet, tt.path, tt.token, nil, rec)
			if rec.Code != tt.status {
				t.Fatalf("GET %s returned %d, want %d: %s", tt.path, rec.Code, tt.status, rec.Body.String())
			}
			if tt.status == http.StatusOK {
				var key api.KeyInfo
				if err := json.NewDecoder(rec.Body).Decode(&key); err != nil {
					t.Fatalf("decode key response: %v", err)
				}
				if !bytes.Equal(key.KeyID, alice.Bundle.KeyID[:]) {
					t.Errorf("key ID = %x, want %x", key.KeyID, alice.Bundle.KeyID)
				}
			}
		})
	}
}

func TestGetKeyByID(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	knownID := hex.EncodeToString(alice.Bundle.KeyID[:])
	path := "/keys/" + knownID
	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, path, alice.Token, nil, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s returned %d, want %d: %s", path, rec.Code, http.StatusOK, rec.Body.String())
	}
	var key api.KeyInfo
	if err := json.NewDecoder(rec.Body).Decode(&key); err != nil {
		t.Fatalf("decode key response: %v", err)
	}
	if key.Status != "ACTIVE" {
		t.Errorf("key status = %q, want ACTIVE", key.Status)
	}

	unknownID := alice.Bundle.KeyID
	unknownID[0] ^= 1
	tests := []struct {
		name   string
		id     string
		status int
	}{
		{"non-hex ID", "g" + knownID[1:], http.StatusBadRequest},
		{"wrong-length ID", knownID[2:], http.StatusBadRequest},
		{"unknown ID", hex.EncodeToString(unknownID[:]), http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := "/keys/" + tt.id
			rec := httptest.NewRecorder()
			doRequest(&s, http.MethodGet, path, alice.Token, nil, rec)
			if rec.Code != tt.status {
				t.Fatalf("GET %s returned %d, want %d: %s", path, rec.Code, tt.status, rec.Body.String())
			}
		})
	}
}

func newRotateRequestForTest(t *testing.T, s *Server, bob *testUser, signer ed25519.PrivateKey) (api.RotateRequest, int64, int64) {
	t.Helper()
	var alice testUser
	newUserForTest(t, s, "alice", &alice)

	var aliceID, bobID int64
	err := s.DB.QueryRow(`
		SELECT alice.id, bob.id
		FROM users AS alice CROSS JOIN users AS bob
		WHERE alice.login = ? AND bob.login = ?
	`, alice.Login, bob.Login).Scan(&aliceID, &bobID)
	if err != nil {
		t.Fatalf("look up alice and bob: %v", err)
	}
	var fileID int64
	insertAccessForTest(t, s, aliceID, bobID, bob.Bundle.KeyID[:], &fileID)
	newBundle := crypto.UserKeyBundle{IdentityPriv: signer}
	newBundle.EncPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate rotated encryption key: %v", err)
	}
	newBundle.EncPub = newBundle.EncPriv.PublicKey()
	if _, err := rand.Read(newBundle.KeyID[:]); err != nil {
		t.Fatalf("generate rotated key ID: %v", err)
	}
	var encPubSig [ed25519.SignatureSize]byte
	crypto.SignEncPub(&newBundle, &encPubSig)
	var dek [crypto.DEKSize]byte
	var wrapped crypto.WrappedDEK
	if err := crypto.WrapDEK(&dek, newBundle.EncPub, newBundle.KeyID, bob.Bundle.IdentityPriv, &wrapped); err != nil {
		t.Fatalf("re-wrap file DEK: %v", err)
	}
	req := api.RotateRequest{
		KeyID:     newBundle.KeyID[:],
		EncPub:    newBundle.EncPub.Bytes(),
		EncPubSig: encPubSig[:],
		Rewrapped: []api.RewrappedDEK{{
			FileID:         fileID,
			RecipientKeyID: wrapped.RecipientKeyID[:],
			SenderKeyID:    newBundle.KeyID[:],
			EphemeralPub:   wrapped.EphemeralPub,
			WrapNonce:      wrapped.WrapNonce,
			CipherDEK:      wrapped.CipherDEK,
			Signature:      wrapped.Signature,
		}},
	}
	return req, bobID, fileID
}

func TestRotateSuccess(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var bob testUser
	newUserForTest(t, &s, "bob", &bob)
	req, bobID, fileID := newRotateRequestForTest(t, &s, &bob, bob.Bundle.IdentityPriv)
	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/keys/rotate", bob.Token, req, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /keys/rotate returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var oldStatus, newStatus string
	var activeCount int
	var recipientKeyID []byte
	err := s.DB.QueryRow(`
		SELECT
			(SELECT status FROM user_keys WHERE user_id = ? AND key_id = ?),
			(SELECT status FROM user_keys WHERE user_id = ? AND key_id = ?),
			(SELECT COUNT(*) FROM user_keys WHERE user_id = ? AND status = 'ACTIVE'),
			(SELECT recipient_key_id FROM file_access WHERE file_id = ? AND user_id = ?)
	`, bobID, bob.Bundle.KeyID[:], bobID, req.KeyID, bobID, fileID, bobID).
		Scan(&oldStatus, &newStatus, &activeCount, &recipientKeyID)
	if err != nil {
		t.Fatalf("read rotated key and file access state: %v", err)
	}
	if oldStatus != "DEPRECATED" {
		t.Errorf("old key status = %q, want DEPRECATED", oldStatus)
	}
	if newStatus != "ACTIVE" {
		t.Errorf("new key status = %q, want ACTIVE", newStatus)
	}
	if activeCount != 1 {
		t.Errorf("Bob's active key count = %d, want 1", activeCount)
	}
	if !bytes.Equal(recipientKeyID, req.KeyID) {
		t.Errorf("file access recipient key ID = %x, want %x", recipientKeyID, req.KeyID)
	}

	var gotIdentityPub, gotEncPub, gotEncPubSig []byte
	err = s.DB.QueryRow(`
		SELECT identity_pub, enc_pub, enc_pub_sig FROM user_keys WHERE key_id = ?
	`, req.KeyID).Scan(&gotIdentityPub, &gotEncPub, &gotEncPubSig)
	if err != nil {
		t.Fatalf("read rotated key row: %v", err)
	}
	if !bytes.Equal(gotIdentityPub, bob.Bundle.IdentityPub) {
		t.Error("identity_pub of the rotated key must be copied from the stored key")
	}
	if !bytes.Equal(gotEncPub, req.EncPub) {
		t.Error("stored enc_pub differs from the request")
	}
	if !bytes.Equal(gotEncPubSig, req.EncPubSig) {
		t.Error("stored enc_pub_sig differs from the request")
	}
}

func TestRotateWrongSignature(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var bob, mallory testUser
	newUserForTest(t, &s, "bob", &bob)
	newUserForTest(t, &s, "mallory", &mallory)
	req, bobID, _ := newRotateRequestForTest(t, &s, &bob, mallory.Bundle.IdentityPriv)
	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/keys/rotate", bob.Token, req, rec)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /keys/rotate returned %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}

	var status string
	err := s.DB.QueryRow(`SELECT status FROM user_keys WHERE user_id = ? AND key_id = ?`,
		bobID, bob.Bundle.KeyID[:]).Scan(&status)
	if err != nil {
		t.Fatalf("read Bob's old key status: %v", err)
	}
	if status != "ACTIVE" {
		t.Errorf("old key status = %q, want ACTIVE", status)
	}
}

func TestRotateForeignFileRollsBack(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var bob testUser
	newUserForTest(t, &s, "bob", &bob)
	req, bobID, fileID := newRotateRequestForTest(t, &s, &bob, bob.Bundle.IdentityPriv)

	foreignItem := req.Rewrapped[0]
	err := s.DB.QueryRow(`
		INSERT INTO files (owner_id, blob_path, size_bytes, kek_key_id, created_at)
		SELECT owner_id, 'foreign.blob', size_bytes, kek_key_id, created_at
		FROM files WHERE id = ?
		RETURNING id
	`, fileID).Scan(&foreignItem.FileID)
	if err != nil {
		t.Fatalf("insert foreign file: %v", err)
	}
	req.Rewrapped = append(req.Rewrapped, foreignItem)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodPost, "/keys/rotate", bob.Token, req, rec)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /keys/rotate returned %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}

	var oldStatus string
	var newKeyCount int
	var recipientKeyID []byte
	err = s.DB.QueryRow(`
		SELECT
			(SELECT status FROM user_keys WHERE user_id = ? AND key_id = ?),
			(SELECT COUNT(*) FROM user_keys WHERE key_id = ?),
			(SELECT recipient_key_id FROM file_access WHERE file_id = ? AND user_id = ?)
	`, bobID, bob.Bundle.KeyID[:], req.KeyID, fileID, bobID).
		Scan(&oldStatus, &newKeyCount, &recipientKeyID)
	if err != nil {
		t.Fatalf("read key and file access state after rejected rotation: %v", err)
	}
	if oldStatus != "ACTIVE" {
		t.Errorf("old key status = %q, want ACTIVE", oldStatus)
	}
	if newKeyCount != 0 {
		t.Errorf("new key row count = %d, want 0", newKeyCount)
	}
	if !bytes.Equal(recipientKeyID, bob.Bundle.KeyID[:]) {
		t.Errorf("file access recipient key ID = %x, want %x", recipientKeyID, bob.Bundle.KeyID)
	}
}

func TestRotateBadLengths(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var bob testUser
	newUserForTest(t, &s, "bob", &bob)
	valid, _, _ := newRotateRequestForTest(t, &s, &bob, bob.Bundle.IdentityPriv)

	tests := []struct {
		name   string
		mutate func(*api.RotateRequest)
	}{
		{"short KeyID", func(req *api.RotateRequest) {
			req.KeyID = req.KeyID[:len(req.KeyID)-1]
		}},
		{"short EncPub", func(req *api.RotateRequest) {
			req.EncPub = req.EncPub[:len(req.EncPub)-1]
		}},
		{"different RecipientKeyID", func(req *api.RotateRequest) {
			req.Rewrapped[0].RecipientKeyID = bytes.Clone(req.KeyID)
			req.Rewrapped[0].RecipientKeyID[0] ^= 1
		}},
		{"short CipherDEK", func(req *api.RotateRequest) {
			item := &req.Rewrapped[0]
			item.CipherDEK = item.CipherDEK[:len(item.CipherDEK)-1]
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := valid
			req.Rewrapped = slices.Clone(valid.Rewrapped)
			tt.mutate(&req)
			rec := httptest.NewRecorder()
			doRequest(&s, http.MethodPost, "/keys/rotate", bob.Token, req, rec)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST /keys/rotate returned %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestRevoke(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice testUser
	newUserForTest(t, &s, "alice", &alice)

	rec := httptest.NewRecorder()
	req := api.RevokeRequest{KeyID: alice.Bundle.KeyID[:]}
	doRequest(&s, http.MethodPost, "/keys/revoke", alice.Token, req, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /keys/revoke returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var status string
	if err := s.DB.QueryRow("SELECT status FROM user_keys WHERE key_id = ?", req.KeyID).Scan(&status); err != nil {
		t.Fatalf("read revoked key status: %v", err)
	}
	if status != "COMPROMISED" {
		t.Errorf("revoked key status = %q, want COMPROMISED", status)
	}

	rec = httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/crl", "", nil, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /crl returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	// The revoked user's token must be dead: session_version was bumped.
	staleRec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/users/alice/keys", alice.Token, nil, staleRec)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("old token after revoke returned %d, want %d", staleRec.Code, http.StatusUnauthorized)
	}

	var crl api.CRLResponse
	if err := json.NewDecoder(rec.Body).Decode(&crl); err != nil {
		t.Fatalf("decode GET /crl response: %v", err)
	}
	if len(crl.RevokedKeyIDs) != 1 || !bytes.Equal(crl.RevokedKeyIDs[0], req.KeyID) {
		t.Errorf("GET /crl revoked key IDs = %x, want [%x]", crl.RevokedKeyIDs, req.KeyID)
	}
}

func TestRevokeForeignKey(t *testing.T) {
	var s Server
	newServerForTest(t, &s)
	var alice, bob testUser
	newUserForTest(t, &s, "alice", &alice)
	newUserForTest(t, &s, "bob", &bob)

	rec := httptest.NewRecorder()
	req := api.RevokeRequest{KeyID: alice.Bundle.KeyID[:]}
	doRequest(&s, http.MethodPost, "/keys/revoke", bob.Token, req, rec)
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /keys/revoke returned %d, want %d: %s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
	var status string
	if err := s.DB.QueryRow("SELECT status FROM user_keys WHERE key_id = ?", req.KeyID).Scan(&status); err != nil {
		t.Fatalf("read alice's key status: %v", err)
	}
	if status != "ACTIVE" {
		t.Errorf("alice's key status = %q, want ACTIVE", status)
	}
}

func TestCRLEmpty(t *testing.T) {
	var s Server
	newServerForTest(t, &s)

	rec := httptest.NewRecorder()
	doRequest(&s, http.MethodGet, "/crl", "", nil, rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /crl returned %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var crl api.CRLResponse
	if err := json.NewDecoder(rec.Body).Decode(&crl); err != nil {
		t.Fatalf("decode GET /crl response: %v", err)
	}
	if crl.RevokedKeyIDs == nil || len(crl.RevokedKeyIDs) != 0 {
		t.Errorf("GET /crl revoked key IDs = %#v, want an empty non-nil list", crl.RevokedKeyIDs)
	}
}
