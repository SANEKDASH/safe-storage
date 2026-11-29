package server

import (
	"testing"
)

// registerForTest registers a user and returns the request it used.
// TODO: build api.RegisterRequest via validRegisterRequest, post it with postRegister,
//       fail the test if the status is not 201. Write the request to out.

func TestSaltKnownUser(t *testing.T) {
	// TODO: register "alice", GET /salt?login=alice, expect 200
	//       and the salt equal to the one sent at registration.
}

func TestSaltUnknownUser(t *testing.T) {
	// TODO: GET /salt?login=ghost twice: both 200, 16 bytes, identical to each other.
	// TODO: GET /salt?login=ghost2: also 16 bytes, but different from ghost's salt.
}

func TestLoginSuccess(t *testing.T) {
	// TODO: register "alice", POST /login with her AuthKey, expect 200.
	// TODO: ParseToken on the returned token with s.Secret: no error,
	//       userID matches the row in users, sessionVersion == 0.
}

func TestLoginWrongAuthKey(t *testing.T) {
	// TODO: register "alice", flip a bit in AuthKey, POST /login, expect 401.
}

func TestLoginUnknownUser(t *testing.T) {
	// TODO: POST /login for a login that was never registered, expect 401.
	// TODO: the response body must be byte-for-byte identical to the
	//       wrong-AuthKey case (no user enumeration).
}

func TestLoginBadInput(t *testing.T) {
	// TODO: table of bad bodies (empty login, auth key of 31 bytes, unknown JSON field,
	//       body bigger than maxLoginBody). Each must give 400.
	//       Use a loop; body in braces, one statement per line.
}

func TestTokenInvalidatedBySessionVersion(t *testing.T) {
	// TODO: register and log in. UPDATE users SET session_version = session_version + 1.
	// TODO: the version stored in the token no longer matches the database value.
	//       Assert that (this is the check the auth middleware will do in batch 2).
}
