package server

import (
	"errors"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var ErrBadToken = errors.New("server: invalid token")

// sessionClaims carries the user id (Subject) and the user's session_version.
type sessionClaims struct {
	SessionVersion int64 `json:"sv"`
	jwt.RegisteredClaims
}

// IssueToken signs a session token valid for ttl. The result is written to out.
func IssueToken(secret []byte, userID int64, sessionVersion int64, ttl time.Duration, out *string) error {
	now := time.Now()
	claims := sessionClaims{
		SessionVersion: sessionVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   strconv.FormatInt(userID, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		return err
	}
	*out = token

	return nil
}

// ParseToken verifies the signature, the algorithm and the expiry,
// then writes the claims to userID and sessionVersion.
// Checking sessionVersion against the database is the caller's job.
func ParseToken(secret []byte, token string, userID *int64, sessionVersion *int64) error {
	var claims sessionClaims
	parsed, err := jwt.ParseWithClaims(token, &claims, func(*jwt.Token) (any, error) {
		return secret, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	if err != nil || !parsed.Valid {
		return ErrBadToken
	}

	id, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil {
		return ErrBadToken
	}
	*userID = id
	*sessionVersion = claims.SessionVersion

	return nil
}
