package server

import (
	"encoding/base64"
	"errors"
	"os"
)

// JWTSecretEnv names the environment variable holding the base64-encoded
// server secret. It must never be hardcoded or logged.
const JWTSecretEnv = "SFS_JWT_SECRET"

const minSecretLen = 32

var ErrNoSecret = errors.New("server: secret is not set")
var ErrShortSecret = errors.New("server: secret is too short")

// LoadSecret reads and validates the server secret.
// The result is written to out.
func LoadSecret(out *[]byte) error {
	encoded := os.Getenv(JWTSecretEnv)
	if encoded == "" {
		return ErrNoSecret
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	if len(decoded) < minSecretLen {
		return ErrShortSecret
	}
	*out = decoded
	return nil
}
