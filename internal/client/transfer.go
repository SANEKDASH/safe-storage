package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

var (
	ErrNotTrusted   = errors.New("client: peer key was not trusted")
	ErrKeyRevoked   = errors.New("client: key is revoked")
	ErrEnvelopeKey  = errors.New("client: envelope is bound to a different key than the current one")
	ErrFileNotFound = errors.New("client: file not found")
	ErrNotOwner     = errors.New("client: only the file owner can share it")
	ErrTooLarge     = errors.New("client: file is too large")
	ErrOutputExists = errors.New("client: output file already exists")
)

// The server accepts containers up to 64 MiB: header + payload + 16-byte GCM tag.
const maxPlaintextSize = 64<<20 - crypto.FileHeaderSize - 16

type recipient struct {
	Login  string
	KeyID  [16]byte
	EncPub *ecdh.PublicKey
}

func (s *Session) trustPeer(login string, info *api.KeyInfo, forSender bool, crl [][]byte, confirm ConfirmFunc) error {
	var result PinResult
	if err := VerifyPeerKey(info, login, forSender, &s.Pins, &result); err != nil {
		return err
	}
	if IsRevoked(info.KeyID, crl) {
		return ErrKeyRevoked
	}
	if result == PinNew {
		var fp string
		crypto.Fingerprint(info.IdentityPub, &fp)
		if confirm == nil || !confirm(login, fp) {
			return ErrNotTrusted
		}
		return s.Pins.Pin(login, info.IdentityPub)
	}
	return nil
}

func (s *Session) resolveRecipients(logins []string, crl [][]byte, confirm ConfirmFunc, out *[]recipient) error {
	seen := make(map[string]bool, len(logins))
	recipients := make([]recipient, 0, len(logins))
	for _, login := range logins {
		if err := ValidateLogin(login); err != nil {
			return err
		}
		if login == s.Login || seen[login] {
			continue
		}
		seen[login] = true
		var info api.KeyInfo
		if err := s.Client.UserKey(login, &info); err != nil {
			return err
		}
		if err := s.trustPeer(login, &info, false, crl, confirm); err != nil {
			return err
		}
		pub, err := ecdh.X25519().NewPublicKey(info.EncPub)
		if err != nil {
			return err
		}
		recipients = append(recipients, recipient{Login: login, KeyID: [16]byte(info.KeyID), EncPub: pub})
	}
	*out = recipients
	return nil
}

func (s *Session) grantFor(dek *[crypto.DEKSize]byte, to *recipient, out *api.Grant) error {
	var wrapped crypto.WrappedDEK
	if err := crypto.WrapDEK(dek, to.EncPub, to.KeyID, s.Bundle.IdentityPriv, &wrapped); err != nil {
		return err
	}
	*out = api.Grant{
		RecipientKeyID: wrapped.RecipientKeyID[:], SenderKeyID: bytes.Clone(s.Bundle.KeyID[:]),
		EphemeralPub: wrapped.EphemeralPub, WrapNonce: wrapped.WrapNonce,
		CipherDEK: wrapped.CipherDEK, Signature: wrapped.Signature,
	}
	return nil
}

func (s *Session) selfRecipient(out *recipient) {
	*out = recipient{Login: s.Login, KeyID: s.Bundle.KeyID, EncPub: s.Bundle.EncPub}
}

func readPlaintext(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxPlaintextSize {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPlaintextSize+1))
	if err != nil {
		crypto.Zeroize(data)
		return nil, err
	}
	if len(data) > maxPlaintextSize {
		crypto.Zeroize(data)
		return nil, ErrTooLarge
	}
	return data, nil
}

func (s *Session) Upload(path string, recipients []string, confirm ConfirmFunc, out *int64) error {
	plaintext, err := readPlaintext(path)
	if err != nil {
		return err
	}
	defer crypto.Zeroize(plaintext)

	var crl [][]byte
	if err := s.Client.CRL(&crl); err != nil {
		return err
	}
	var others []recipient
	if err := s.resolveRecipients(recipients, crl, confirm, &others); err != nil {
		return err
	}
	var dek [crypto.DEKSize]byte
	defer crypto.Zeroize(dek[:])
	var header crypto.FileHeader
	var ciphertext []byte
	if err := crypto.EncryptFile(plaintext, s.Bundle.KeyID, &dek, &header, &ciphertext); err != nil {
		return err
	}
	grants := make([]api.Grant, 1+len(others))
	var self recipient
	s.selfRecipient(&self)
	if err := s.grantFor(&dek, &self, &grants[0]); err != nil {
		return err
	}
	for i := range others {
		if err := s.grantFor(&dek, &others[i], &grants[i+1]); err != nil {
			return err
		}
	}

	var serialized [crypto.FileHeaderSize]byte
	crypto.SerializeFileHeader(&header, &serialized)
	container := make([]byte, len(serialized)+len(ciphertext))
	copy(container, serialized[:])
	copy(container[len(serialized):], ciphertext)
	var fileID int64
	if err := s.Client.Upload(container, &fileID); err != nil {
		return err
	}
	if err := s.Client.Grant(fileID, grants); err != nil {
		return err
	}
	*out = fileID
	return nil
}

func (s *Session) unwrapEnvelope(item *api.AccessItem, owner string, crl [][]byte, confirm ConfirmFunc, dek *[crypto.DEKSize]byte) error {
	if !bytes.Equal(item.RecipientKeyID, s.Bundle.KeyID[:]) || len(item.SenderKeyID) != 16 {
		return ErrEnvelopeKey
	}
	senderID := [16]byte(item.SenderKeyID)
	var info api.KeyInfo
	if err := s.Client.KeyByID(senderID, &info); err != nil {
		return err
	}
	if !bytes.Equal(info.KeyID, senderID[:]) {
		return ErrEnvelopeKey
	}
	if bytes.Equal(info.IdentityPub, s.Bundle.IdentityPub) {
		if info.Status == "COMPROMISED" || IsRevoked(info.KeyID, crl) {
			return ErrKeyRevoked
		}
		if err := crypto.VerifyEncPub(info.IdentityPub, senderID, info.EncPub, info.EncPubSig); err != nil {
			return err
		}
	} else if err := s.trustPeer(owner, &info, true, crl, confirm); err != nil {
		return err
	}
	wrapped := crypto.WrappedDEK{
		RecipientKeyID: s.Bundle.KeyID,
		EphemeralPub:   bytes.Clone(item.EphemeralPub), WrapNonce: bytes.Clone(item.WrapNonce),
		CipherDEK: bytes.Clone(item.CipherDEK), Signature: bytes.Clone(item.Signature),
	}
	return crypto.UnwrapDEK(&wrapped, s.Bundle.EncPriv, ed25519.PublicKey(info.IdentityPub), dek)
}

func (s *Session) ownerOf(fileID int64, out *string) error {
	var files []api.FileInfo
	if err := s.Client.ListFiles(&files); err != nil {
		return err
	}
	for _, file := range files {
		if file.FileID == fileID {
			*out = file.OwnerLogin
			return nil
		}
	}
	return ErrFileNotFound
}

func (s *Session) fetchDEK(fileID int64, confirm ConfirmFunc, owner *string, dek *[crypto.DEKSize]byte) error {
	if err := s.ownerOf(fileID, owner); err != nil {
		return err
	}
	var items []api.AccessItem
	if err := s.Client.MyAccess(fileID, nil, &items); err != nil {
		return err
	}
	if len(items) != 1 || items[0].FileID != fileID {
		return ErrFileNotFound
	}
	var crl [][]byte
	if err := s.Client.CRL(&crl); err != nil {
		return err
	}
	return s.unwrapEnvelope(&items[0], *owner, crl, confirm, dek)
}

func (s *Session) Download(fileID int64, outPath string, overwrite bool, confirm ConfirmFunc) error {
	if !overwrite {
		if _, err := os.Lstat(outPath); err == nil {
			return ErrOutputExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var owner string
	var dek [crypto.DEKSize]byte
	defer crypto.Zeroize(dek[:])
	if err := s.fetchDEK(fileID, confirm, &owner, &dek); err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := s.Client.Download(fileID, &buf); err != nil {
		return err
	}
	if buf.Len() < crypto.FileHeaderSize+16 {
		return errors.New("client: truncated encrypted file")
	}
	var header crypto.FileHeader
	if err := crypto.ParseFileHeader(buf.Bytes()[:crypto.FileHeaderSize], &header); err != nil {
		return err
	}
	var plaintext []byte
	if err := crypto.DecryptFile(&header, buf.Bytes()[crypto.FileHeaderSize:], &dek, &plaintext); err != nil {
		return err
	}
	defer crypto.Zeroize(plaintext)
	return writeOutputFile(outPath, plaintext, overwrite)
}

func (s *Session) Share(fileID int64, recipients []string, confirm ConfirmFunc) error {
	var owner string
	var dek [crypto.DEKSize]byte
	defer crypto.Zeroize(dek[:])
	if err := s.fetchDEK(fileID, confirm, &owner, &dek); err != nil {
		return err
	}
	if owner != s.Login {
		return ErrNotOwner
	}
	var crl [][]byte
	if err := s.Client.CRL(&crl); err != nil {
		return err
	}
	var others []recipient
	if err := s.resolveRecipients(recipients, crl, confirm, &others); err != nil {
		return err
	}
	if len(others) == 0 {
		return errors.New("client: at least one other recipient is required")
	}
	grants := make([]api.Grant, len(others))
	for i := range others {
		if err := s.grantFor(&dek, &others[i], &grants[i]); err != nil {
			return err
		}
	}
	return s.Client.Grant(fileID, grants)
}

func (s *Session) List(out *[]api.FileInfo) error {
	return s.Client.ListFiles(out)
}

func writeOutputFile(path string, data []byte, overwrite bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".sfs-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if overwrite {
		return os.Rename(f.Name(), path)
	}
	if err := os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return ErrOutputExists
	} else {
		return err
	}
}
