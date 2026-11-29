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

// fakeSalt derives a stable, unpredictable salt for logins that do not exist,
// so GET /salt does not reveal which logins are registered.
func fakeSalt(secret []byte, login string, out *[crypto.SaltSize]byte) {
	// TODO: mac := hmac.New(sha256.New, secret).
	// TODO: write the label "sfs-fake-salt-v1" and then login into mac.
	// TODO: copy the first crypto.SaltSize bytes of mac.Sum(nil) into out.
}

// GET /salt?login=...
func (s *Server) handleSalt(w http.ResponseWriter, r *http.Request) {
	// TODO: login := r.URL.Query().Get("login"); empty or longer than maxLoginLen -> 400.

	// TODO: SELECT argon2_salt FROM users WHERE login = ?  (QueryRow + Scan).
	// TODO: sql.ErrNoRows (errors.Is) -> use fakeSalt instead of a stored salt.
	//       Any other error -> 500 without details.

	// TODO: respond 200 with Content-Type application/json and api.SaltResponse.
}

// POST /login
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	// TODO: r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody).
	// TODO: decode api.LoginRequest with DisallowUnknownFields, error -> 400.
	// TODO: validate: login 1..maxLoginLen, len(AuthKey) == 32, otherwise 400.

	// TODO: SELECT id, auth_key_hash, session_version FROM users WHERE login = ?
	//       Scan into an int64, a []byte and an int64.
	// TODO: if sql.ErrNoRows: use a dummy stored hash (sha256 of 32 zero bytes)
	//       and remember that the user does not exist. Other errors -> 500.

	// TODO: got := sha256.Sum256(req.AuthKey).
	// TODO: ok := subtle.ConstantTimeCompare(got[:], storedHash) == 1.
	//       Always run the comparison, even for an unknown user, so both
	//       paths take similar time.

	// TODO: if the user does not exist or !ok: answer 401 with the SAME body
	//       for both cases ("invalid credentials").

	// TODO: IssueToken(s.Secret, id, sessionVersion, sessionTTL, &token), error -> 500.
	// TODO: respond 200 with Content-Type application/json and api.LoginResponse.

	// Never log the request body, the Auth_Key or the token.
}

var _ = hmac.New
var _ = subtle.ConstantTimeCompare
var _ = json.NewDecoder
var _ = errors.Is
var _ sql.NullString
var _ = sha256.New
var _ = http.StatusOK
var _ api.LoginRequest
