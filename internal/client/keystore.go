package client

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"safe-storage/internal/crypto"
)

// Env describes where the client keeps its files and which server it talks to.
// Files inside Dir (created with 0700):
//
//	pins.json              pin store, see trust.go
//	<login>.keystore       salt (16 bytes) || crypto.SealKeyBundle output
//	<login>.keystore.new   pending key after a rotation, see session.go
type Env struct {
	Dir           string
	ServerURL     string
	AllowInsecure bool
}

var (
	ErrBadLogin        = errors.New("client: login must be 1-64 characters from A-Z a-z 0-9 _ -")
	ErrNoKeystore      = errors.New("client: no local keystore for this login")
	ErrKeystoreExists  = errors.New("client: a local keystore for this login already exists")
	ErrBadKeystoreFile = errors.New("client: keystore file is damaged")
)

// The login becomes part of a file name, so the charset is strict.
var loginPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

const (
	keystoreSuffix  = ".keystore"
	pendingSuffix   = ".new"
	maxKeystoreFile = 4096
)

func ValidateLogin(login string) error {
	if !loginPattern.MatchString(login) {
		return ErrBadLogin
	}
	return nil
}

func (e *Env) pinsPath() string {
	return filepath.Join(e.Dir, "pins.json")
}

func (e *Env) keystorePath(login string, out *string) error {
	if err := ValidateLogin(login); err != nil {
		return err
	}
	*out = filepath.Join(e.Dir, login+keystoreSuffix)
	return nil
}

// createKeystoreFile writes salt and sealed keys without replacing an existing file.
func createKeystoreFile(path string, salt, sealed []byte) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrKeystoreExists
	}
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, f.Close())
		if err != nil {
			removeErr := os.Remove(path)
			if !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if _, err := f.Write(salt); err != nil {
		return err
	}
	if _, err := f.Write(sealed); err != nil {
		return err
	}
	return f.Sync()
}

func readKeystoreFile(path string, salt *[crypto.SaltSize]byte, sealed *[]byte) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoKeystore
	}
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeystoreFile+1))
	if err != nil {
		return err
	}
	if len(data) <= crypto.SaltSize || len(data) > maxKeystoreFile {
		return ErrBadKeystoreFile
	}
	copy(salt[:], data[:crypto.SaltSize])
	*sealed = bytes.Clone(data[crypto.SaltSize:])
	return nil
}
