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
