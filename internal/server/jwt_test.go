package server

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestTokenRoundTrip(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)

	var token string
	if err := IssueToken(secret, 42, 7, time.Minute, &token); err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	var userID, version int64
	if err := ParseToken(secret, token, &userID, &version); err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if userID != 42 || version != 7 {
		t.Fatalf("ParseToken returned userID %d and version %d, want 42 and 7", userID, version)
	}
}

func TestTokenWrongSecret(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	wrongSecret := []byte("fedcba9876543210fedcba9876543210")

	var token string
	if err := IssueToken(secret, 42, 7, time.Minute, &token); err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	var userID, version int64
	if err := ParseToken(wrongSecret, token, &userID, &version); !errors.Is(err, ErrBadToken) {
		t.Fatalf("ParseToken with wrong secret: got %v, want ErrBadToken", err)
	}
}

func TestTokenExpired(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	var token string
	if err := IssueToken(secret, 42, 7, time.Minute*-1, &token); err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	var userID, version int64
	if err := ParseToken(secret, token, &userID, &version); !errors.Is(err, ErrBadToken) {
		t.Fatalf("ParseToken with expired token: got %v, want ErrBadToken", err)
	}
}

func TestTokenTampered(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	var token string
	if err := IssueToken(secret, 42, 7, time.Minute, &token); err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[1] == "" {
		t.Fatal("IssueToken returned a malformed JWT")
	}
	payload := []byte(parts[1])
	if payload[0] == 'A' {
		payload[0] = 'B'
	} else {
		payload[0] = 'A'
	}
	parts[1] = string(payload)

	var userID, version int64
	if err := ParseToken(secret, strings.Join(parts, "."), &userID, &version); !errors.Is(err, ErrBadToken) {
		t.Fatalf("ParseToken with tampered payload: got %v, want ErrBadToken", err)
	}
}

func TestTokenAlgNone(t *testing.T) {
	claims := sessionClaims{
		SessionVersion: 7,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "42",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}

	secret := []byte("0123456789abcdef0123456789abcdef")
	var userID, version int64
	if err := ParseToken(secret, token, &userID, &version); !errors.Is(err, ErrBadToken) {
		t.Fatalf("ParseToken with alg none: got %v, want ErrBadToken", err)
	}
}
