package client

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

// PinResult is the outcome of comparing a peer's Identity key with the pin store.
type PinResult int

const (
	PinNew      PinResult = iota // never seen: ask the user, then call Pin
	PinMatch                     // same key as pinned
	PinMismatch                  // different key than pinned: refuse
)

var ErrPinMismatch = errors.New("client: identity key differs from the pinned one")
var ErrKeyNotUsable = errors.New("client: peer key is not usable")
var ErrCorruptPins = errors.New("client: pin store is corrupt")

const pinFileVersion = 1

// pinFile is the on-disk format. []byte values are encoded as base64 by encoding/json.
type pinFile struct {
	Version int               `json:"version"`
	Pins    map[string][]byte `json:"pins"` // login -> Ed25519 identity public key
}

// PinStore maps logins to pinned Identity public keys and persists them.
type PinStore struct {
	path string
	pins map[string][]byte
}

// LoadPins reads the store at path into out. A missing file gives an empty store.
// Any other problem, including a damaged file, is an error: never fall back to empty.
func LoadPins(path string, out *PinStore) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		*out = PinStore{path: path, pins: make(map[string][]byte)}
		return nil
	}
	if err != nil {
		return err
	}

	var file pinFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil || file.Version != pinFileVersion {
		return ErrCorruptPins
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return ErrCorruptPins
	}
	if file.Pins == nil {
		file.Pins = make(map[string][]byte)
	}
	for login, key := range file.Pins {
		if login == "" || len(key) != 32 {
			return ErrCorruptPins
		}
	}
	*out = PinStore{path: path, pins: file.Pins}
	return nil
}

// Check compares identityPub with the pin for login.
func (p *PinStore) Check(login string, identityPub []byte, out *PinResult) {
	pinned, exists := p.pins[login]
	switch {
	case !exists:
		*out = PinNew
	case subtle.ConstantTimeCompare(pinned, identityPub) == 1:
		*out = PinMatch
	default:
		*out = PinMismatch
	}
}

// Pin records identityPub for login and saves the store.
// It never overwrites an existing different pin: use Forget first.
func (p *PinStore) Pin(login string, identityPub []byte) error {
	if p.pins == nil {
		p.pins = make(map[string][]byte)
	}

	if login == "" || len(identityPub) != 32 {
		return errors.New("client: invalid login or identity key")
	}
	var result PinResult
	p.Check(login, identityPub, &result)
	switch result {
	case PinMismatch:
		return ErrPinMismatch
	case PinMatch:
		return nil
	}

	p.pins[login] = bytes.Clone(identityPub)
	if err := p.save(); err != nil {
		delete(p.pins, login)
		return err
	}
	return nil
}

// Forget removes the pin for login and saves the store.
// The user must have verified the new fingerprint out of band before calling this.
func (p *PinStore) Forget(login string) error {
	key, exists := p.pins[login]
	if !exists {
		return nil
	}
	delete(p.pins, login)
	if err := p.save(); err != nil {
		p.pins[login] = key
		return err
	}
	return nil
}

// save writes the store atomically using a temporary file in the same directory.
func (p *PinStore) save() error {
	dir := filepath.Dir(p.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(pinFile{Version: pinFileVersion, Pins: p.pins})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(p.path)+".tmp-*")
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
	return os.Rename(f.Name(), p.path)
}

// VerifyPeerKey checks the peer's signed bundle and compares its identity with the pin.
// On PinNew the caller must show the fingerprint and ask before pinning.
func VerifyPeerKey(info *api.KeyInfo, login string, forSender bool, pins *PinStore, out *PinResult) error {
	if len(info.KeyID) != 16 || len(info.IdentityPub) != 32 || len(info.EncPub) != 32 || len(info.EncPubSig) != 64 {
		return ErrKeyNotUsable
	}
	if info.Status != "ACTIVE" && !(forSender && info.Status == "DEPRECATED") {
		return ErrKeyNotUsable
	}
	if err := crypto.VerifyEncPub(info.IdentityPub, [16]byte(info.KeyID), info.EncPub, info.EncPubSig); err != nil {
		return err
	}
	pins.Check(login, info.IdentityPub, out)
	if *out == PinMismatch {
		return ErrPinMismatch
	}
	return nil
}

// IsRevoked reports whether keyID is in the CRL.
func IsRevoked(keyID []byte, crl [][]byte) bool {
	for _, revoked := range crl {
		if bytes.Equal(revoked, keyID) {
			return true
		}
	}
	return false
}

// Fingerprints iterates over pinned logins in sorted order.
func (p *PinStore) Fingerprints() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, login := range slices.Sorted(maps.Keys(p.pins)) {
			var fingerprint string
			crypto.Fingerprint(p.pins[login], &fingerprint)
			if !yield(login, fingerprint) {
				return
			}
		}
	}
}
