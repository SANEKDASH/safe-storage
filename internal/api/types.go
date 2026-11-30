package api

// RegisterRequest is the body of POST /register.
// []byte fields are encoded as base64 by encoding/json.
type RegisterRequest struct {
	Login       string `json:"login"`
	Argon2Salt  []byte `json:"argon2_salt"`  // 16 bytes
	AuthKey     []byte `json:"auth_key"`     // 32 bytes
	KeyID       []byte `json:"key_id"`       // 16 bytes
	IdentityPub []byte `json:"identity_pub"` // 32 bytes
	EncPub      []byte `json:"enc_pub"`      // 32 bytes
	EncPubSig   []byte `json:"enc_pub_sig"`  // 64 bytes
}

// SaltResponse is the body of GET /salt?login=...
type SaltResponse struct {
	Salt []byte `json:"salt"` // 16 bytes
}

// LoginRequest is the body of POST /login.
type LoginRequest struct {
	Login   string `json:"login"`
	AuthKey []byte `json:"auth_key"` // 32 bytes
}

// LoginResponse is the body of a successful POST /login.
type LoginResponse struct {
	Token string `json:"token"`
}

// KeyInfo describes one public key bundle of a user.
type KeyInfo struct {
	KeyID       []byte `json:"key_id"`       // 16 bytes
	IdentityPub []byte `json:"identity_pub"` // 32 bytes
	EncPub      []byte `json:"enc_pub"`      // 32 bytes
	EncPubSig   []byte `json:"enc_pub_sig"`  // 64 bytes
	Status      string `json:"status"`
}

// RewrappedDEK replaces one file_access row during key rotation.
type RewrappedDEK struct {
	FileID         int64  `json:"file_id"`
	RecipientKeyID []byte `json:"recipient_key_id"` // 16 bytes, must equal the new key id
	SenderKeyID    []byte `json:"sender_key_id"`    // 16 bytes, must equal the new key id
	EphemeralPub   []byte `json:"ephemeral_pub"`    // 32 bytes
	WrapNonce      []byte `json:"wrap_nonce"`       // 12 bytes
	CipherDEK      []byte `json:"cipher_dek"`       // 48 bytes
	Signature      []byte `json:"signature"`        // 64 bytes
}

// RotateRequest is the body of POST /keys/rotate.
// There is deliberately no identity_pub: the server uses the stored one.
type RotateRequest struct {
	KeyID     []byte         `json:"key_id"`      // 16 bytes
	EncPub    []byte         `json:"enc_pub"`     // 32 bytes
	EncPubSig []byte         `json:"enc_pub_sig"` // 64 bytes
	Rewrapped []RewrappedDEK `json:"rewrapped"`
}

// RevokeRequest is the body of POST /keys/revoke.
type RevokeRequest struct {
	KeyID []byte `json:"key_id"` // 16 bytes
}

// CRLResponse is the body of GET /crl.
type CRLResponse struct {
	RevokedKeyIDs [][]byte `json:"revoked_key_ids"`
}

// UploadResponse is the body of a successful POST /files.
type UploadResponse struct {
	FileID int64 `json:"file_id"`
}

// Grant is one WrappedDEK envelope for one recipient.
type Grant struct {
	RecipientKeyID []byte `json:"recipient_key_id"` // 16 bytes, ACTIVE key of the recipient
	SenderKeyID    []byte `json:"sender_key_id"`    // 16 bytes, ACTIVE key of the caller
	EphemeralPub   []byte `json:"ephemeral_pub"`    // 32 bytes
	WrapNonce      []byte `json:"wrap_nonce"`       // 12 bytes
	CipherDEK      []byte `json:"cipher_dek"`       // 48 bytes
	Signature      []byte `json:"signature"`        // 64 bytes
}

// GrantRequest is the body of POST /files/{id}/access.
type GrantRequest struct {
	Grants []Grant `json:"grants"`
}

// FileInfo describes a file the caller has access to.
type FileInfo struct {
	FileID     int64  `json:"file_id"`
	OwnerLogin string `json:"owner_login"`
	SizeBytes  int64  `json:"size_bytes"`
	CreatedAt  int64  `json:"created_at"`
}

// FileListResponse is the body of GET /files.
type FileListResponse struct {
	Files []FileInfo `json:"files"`
}

// AccessItem is one of the caller's own envelopes.
type AccessItem struct {
	FileID         int64  `json:"file_id"`
	RecipientKeyID []byte `json:"recipient_key_id"`
	SenderKeyID    []byte `json:"sender_key_id"`
	EphemeralPub   []byte `json:"ephemeral_pub"`
	WrapNonce      []byte `json:"wrap_nonce"`
	CipherDEK      []byte `json:"cipher_dek"`
	Signature      []byte `json:"signature"`
}

// AccessResponse is the body of GET /access.
type AccessResponse struct {
	Items []AccessItem `json:"items"`
}
