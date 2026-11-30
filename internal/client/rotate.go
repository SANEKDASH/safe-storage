package client

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"os"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

var (
	ErrTooManyFiles = errors.New("client: too many files for one rotation")
)

// maxRewrapPerBatch mirrors the server limit. At this many envelopes there may be more.
const maxRewrapPerBatch = 1000

// Rotate replaces the X25519 key pair while keeping the identity key.
func (s *Session) Rotate() error {
	var path string
	if err := s.Env.keystorePath(s.Login, &path); err != nil {
		return err
	}
	pending := path + pendingSuffix
	if _, err := os.Lstat(pending); err == nil {
		return ErrPendingKeyFile
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var items []api.AccessItem
	if err := s.Client.MyAccess(0, &s.Bundle.KeyID, &items); err != nil {
		return err
	}
	if len(items) >= maxRewrapPerBatch {
		return ErrTooManyFiles
	}
	var files []api.FileInfo
	if err := s.Client.ListFiles(&files); err != nil {
		return err
	}
	owners := make(map[int64]string, len(files))
	for _, file := range files {
		owners[file.FileID] = file.OwnerLogin
	}
	var crl [][]byte
	if err := s.Client.CRL(&crl); err != nil {
		return err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	bundle := s.Bundle
	bundle.EncPriv, bundle.EncPub = priv, priv.PublicKey()
	if _, err := rand.Read(bundle.KeyID[:]); err != nil {
		return err
	}

	var sig [64]byte
	crypto.SignEncPub(&bundle, &sig)
	req := api.RotateRequest{
		KeyID: bundle.KeyID[:], EncPub: bundle.EncPub.Bytes(), EncPubSig: sig[:],
		Rewrapped: make([]api.RewrappedDEK, 0, len(items)),
	}
	for _, item := range items {
		owner, ok := owners[item.FileID]
		if !ok {
			return ErrFileNotFound
		}
		var dek [crypto.DEKSize]byte
		if err := s.unwrapEnvelope(&item, owner, crl, nil, &dek); err != nil {
			crypto.Zeroize(dek[:])
			return err
		}
		var wrapped crypto.WrappedDEK
		err := crypto.WrapDEK(&dek, bundle.EncPub, bundle.KeyID, bundle.IdentityPriv, &wrapped)
		crypto.Zeroize(dek[:])
		if err != nil {
			return err
		}
		req.Rewrapped = append(req.Rewrapped, api.RewrappedDEK{
			FileID: item.FileID, RecipientKeyID: bundle.KeyID[:], SenderKeyID: bundle.KeyID[:],
			EphemeralPub: wrapped.EphemeralPub, WrapNonce: wrapped.WrapNonce,
			CipherDEK: wrapped.CipherDEK, Signature: wrapped.Signature,
		})
	}

	var salt [crypto.SaltSize]byte
	var sealed []byte
	if err := readKeystoreFile(path, &salt, &sealed); err != nil {
		return err
	}
	if err := crypto.SealKeyBundle(&bundle, &s.master, &sealed); err != nil {
		return err
	}
	if err := createKeystoreFile(pending, salt[:], sealed); err != nil {
		return err
	}
	if err := s.Client.Rotate(&req); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			return errors.Join(err, os.Remove(pending))
		}
		return fmt.Errorf("rotation outcome is unknown, rerun any session command to recover: %w", err)
	}
	if err := os.Rename(pending, path); err != nil {
		return fmt.Errorf("rotation committed, rerun any session command to recover: %w", err)
	}
	s.Bundle = bundle
	return nil
}

// Revoke marks the current key compromised on the server.
func (s *Session) Revoke() error {
	return s.Client.Revoke(s.Bundle.KeyID)
}
