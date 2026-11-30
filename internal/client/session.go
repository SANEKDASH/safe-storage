package client

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

// ConfirmFunc asks the user whether to trust a never-seen peer, showing the fingerprint.
// A nil ConfirmFunc means "never trust anyone new".
type ConfirmFunc func(login string, fingerprint string) bool

const minPasswordLen = 8

var (
	ErrWeakPassword   = errors.New("client: password is too short")
	ErrSaltMismatch   = errors.New("client: server returned a different salt than the local keystore, possible tampering")
	ErrPendingKeyFile = errors.New("client: pending rotation key file could not be recovered, keep it and inspect it by hand")
)

// Session is a logged-in user. Close zeroizes the secrets it holds.
type Session struct {
	Env    *Env
	Client Client
	Login  string
	Bundle crypto.UserKeyBundle
	Pins   PinStore
	master [32]byte
}

// Register creates the local keystore first, then the account.
func Register(env *Env, login string, password []byte) error {
	var path string
	if err := env.keystorePath(login, &path); err != nil {
		return err
	}
	if len(password) < minPasswordLen {
		return ErrWeakPassword
	}
	var c Client
	if err := NewClient(env.ServerURL, env.AllowInsecure, &c); err != nil {
		return err
	}
	var salt [crypto.SaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return err
	}
	var master, authKey [32]byte
	defer crypto.Zeroize(master[:])
	defer crypto.Zeroize(authKey[:])
	if err := crypto.DeriveMasterKey(password, salt[:], &master); err != nil {
		return err
	}
	if err := crypto.DeriveAuthKey(&master, &authKey); err != nil {
		return err
	}
	var bundle crypto.UserKeyBundle
	if err := crypto.GenerateUserKeyBundle(&bundle); err != nil {
		return err
	}
	defer crypto.Zeroize(bundle.IdentityPriv)
	var sig [64]byte
	crypto.SignEncPub(&bundle, &sig)

	var sealed []byte
	if err := crypto.SealKeyBundle(&bundle, &master, &sealed); err != nil {
		return err
	}
	if err := createKeystoreFile(path, salt[:], sealed); err != nil {
		return err
	}
	err := c.Register(&api.RegisterRequest{
		Login: login, Argon2Salt: salt[:], AuthKey: authKey[:], KeyID: bundle.KeyID[:],
		IdentityPub: bundle.IdentityPub, EncPub: bundle.EncPub.Bytes(), EncPubSig: sig[:],
	})
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return errors.Join(err, os.Remove(path))
	}
	return err
}

// OpenSession decrypts the local keys before contacting the server.
func OpenSession(env *Env, login string, password []byte, out *Session) error {
	var path string
	if err := env.keystorePath(login, &path); err != nil {
		return err
	}
	s := Session{Env: env, Login: login}
	if err := NewClient(env.ServerURL, env.AllowInsecure, &s.Client); err != nil {
		return err
	}
	if err := LoadPins(env.pinsPath(), &s.Pins); err != nil {
		return err
	}
	var salt [crypto.SaltSize]byte
	var sealed []byte
	if err := readKeystoreFile(path, &salt, &sealed); err != nil {
		return err
	}
	success := false
	defer func() {
		crypto.Zeroize(s.master[:])
		if !success {
			s.Close()
		}
	}()
	if err := crypto.DeriveMasterKey(password, salt[:], &s.master); err != nil {
		return err
	}
	if err := crypto.OpenKeyBundle(sealed, &s.master, &s.Bundle); err != nil {
		return err
	}
	var serverSalt []byte
	if err := s.Client.Salt(login, &serverSalt); err != nil {
		return err
	}
	if !bytes.Equal(serverSalt, salt[:]) {
		return ErrSaltMismatch
	}
	var authKey [32]byte
	if err := crypto.DeriveAuthKey(&s.master, &authKey); err != nil {
		crypto.Zeroize(authKey[:])
		return err
	}
	err := s.Client.Login(login, authKey[:])
	crypto.Zeroize(authKey[:])
	if err != nil {
		return err
	}
	if err := s.recoverPendingRotation(); err != nil {
		return err
	}
	*out = s
	success = true
	return nil
}

// Close wipes the master key and the Ed25519 private key.
func (s *Session) Close() {
	crypto.Zeroize(s.master[:])
	crypto.Zeroize(s.Bundle.IdentityPriv)
	s.Bundle = crypto.UserKeyBundle{}
	s.Client.token = ""
}

func (s *Session) Fingerprint(out *string) {
	crypto.Fingerprint(s.Bundle.IdentityPub, out)
}

// recoverPendingRotation reconciles an interrupted rotation with the active key.
func (s *Session) recoverPendingRotation() error {
	var path string
	if err := s.Env.keystorePath(s.Login, &path); err != nil {
		return err
	}
	pending := path + pendingSuffix
	var salt [crypto.SaltSize]byte
	var sealed []byte
	if err := readKeystoreFile(pending, &salt, &sealed); err != nil {
		if errors.Is(err, ErrNoKeystore) {
			return nil
		}
		return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
	}
	var bundle crypto.UserKeyBundle
	if err := crypto.OpenKeyBundle(sealed, &s.master, &bundle); err != nil {
		return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
	}
	keep := false
	defer func() {
		if !keep {
			crypto.Zeroize(bundle.IdentityPriv)
		}
	}()
	var currentSalt [crypto.SaltSize]byte
	if err := readKeystoreFile(path, &currentSalt, &sealed); err != nil {
		return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
	}
	if salt != currentSalt || !bytes.Equal(bundle.IdentityPub, s.Bundle.IdentityPub) {
		return ErrPendingKeyFile
	}

	var info api.KeyInfo
	if err := s.Client.UserKey(s.Login, &info); err != nil {
		return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
	}
	if len(info.KeyID) != 16 || info.Status != "ACTIVE" || !bytes.Equal(info.IdentityPub, s.Bundle.IdentityPub) ||
		crypto.VerifyEncPub(info.IdentityPub, [16]byte(info.KeyID), info.EncPub, info.EncPubSig) != nil {
		return ErrPendingKeyFile
	}
	switch {
	case bytes.Equal(info.KeyID, bundle.KeyID[:]) && bytes.Equal(info.EncPub, bundle.EncPub.Bytes()):
		if err := os.Rename(pending, path); err != nil {
			return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
		}
		crypto.Zeroize(s.Bundle.IdentityPriv)
		s.Bundle = bundle
		keep = true
		return nil
	case bytes.Equal(info.KeyID, s.Bundle.KeyID[:]) && bytes.Equal(info.EncPub, s.Bundle.EncPub.Bytes()):
		if err := os.Remove(pending); err != nil {
			return fmt.Errorf("%w: %w", ErrPendingKeyFile, err)
		}
		return nil
	default:
		return ErrPendingKeyFile
	}
}
