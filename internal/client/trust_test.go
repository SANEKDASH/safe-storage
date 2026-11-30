package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"safe-storage/internal/api"
	"safe-storage/internal/crypto"
)

// bundleForTest creates a fresh key bundle.
func bundleForTest(t *testing.T, out *crypto.UserKeyBundle) {
	t.Helper()

	err := crypto.GenerateUserKeyBundle(out)
	if err != nil {
		t.Fatal(err)
	}
}

// keyInfoForTest builds a correctly signed api.KeyInfo for a bundle.
func keyInfoForTest(t *testing.T, b *crypto.UserKeyBundle, status string, out *api.KeyInfo) {
	t.Helper()
	var sig [64]byte
	crypto.SignEncPub(b, &sig)
	*out = api.KeyInfo{
		KeyID:       bytes.Clone(b.KeyID[:]),
		IdentityPub: bytes.Clone(b.IdentityPub),
		EncPub:      bytes.Clone(b.EncPub.Bytes()),
		EncPubSig:   bytes.Clone(sig[:]),
		Status:      status,
	}
}

func pinsPathForTest(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "pins.json")
}

func loadPinsForTest(t *testing.T, path string) *PinStore {
	t.Helper()
	var pins PinStore
	if err := LoadPins(path, &pins); err != nil {
		t.Fatal(err)
	}
	return &pins
}

func pinForTest(t *testing.T, pins *PinStore, login string, key []byte) {
	t.Helper()
	if err := pins.Pin(login, key); err != nil {
		t.Fatal(err)
	}
}

func expectPin(t *testing.T, pins *PinStore, login string, key []byte, want PinResult) {
	t.Helper()
	var got PinResult
	pins.Check(login, key, &got)
	if got != want {
		t.Fatalf("pin check for %q = %v, want %v", login, got, want)
	}
}

func TestPinNewMatchMismatch(t *testing.T) {
	pins := loadPinsForTest(t, pinsPathForTest(t))
	key1, key2 := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	expectPin(t, pins, "bob", key1, PinNew)
	pinForTest(t, pins, "bob", key1)
	expectPin(t, pins, "bob", key1, PinMatch)
	expectPin(t, pins, "bob", key2, PinMismatch)
	expectPin(t, pins, "alice", key1, PinNew)
}

func TestPinPersistsAcrossLoad(t *testing.T) {
	path := pinsPathForTest(t)
	key := make([]byte, 32)
	pinForTest(t, loadPinsForTest(t, path), "bob", key)
	expectPin(t, loadPinsForTest(t, path), "bob", key, PinMatch)
}

func TestPinNeverOverwrites(t *testing.T) {
	pins := loadPinsForTest(t, pinsPathForTest(t))
	key1, key2 := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	pinForTest(t, pins, "bob", key1)
	if err := pins.Pin("bob", key2); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("pin different key: %v", err)
	}
	expectPin(t, pins, "bob", key1, PinMatch)
	pinForTest(t, pins, "bob", key1)
}

func TestForgetThenRepin(t *testing.T) {
	path := pinsPathForTest(t)
	pins := loadPinsForTest(t, path)
	key1, key2 := make([]byte, 32), bytes.Repeat([]byte{1}, 32)
	pinForTest(t, pins, "bob", key1)
	if err := pins.Forget("bob"); err != nil {
		t.Fatal(err)
	}
	expectPin(t, pins, "bob", key1, PinNew)
	expectPin(t, loadPinsForTest(t, path), "bob", key1, PinNew)
	pinForTest(t, pins, "bob", key2)
	expectPin(t, pins, "bob", key2, PinMatch)
	expectPin(t, loadPinsForTest(t, path), "bob", key2, PinMatch)
}

func TestPinRejectsBadInput(t *testing.T) {
	pins := loadPinsForTest(t, pinsPathForTest(t))
	key := make([]byte, 32)
	if err := pins.Pin("", key); err == nil {
		t.Fatal("empty login was accepted")
	}
	if err := pins.Pin("bob", key[:31]); err == nil {
		t.Fatal("short key was accepted")
	}
	expectPin(t, pins, "", key, PinNew)
	expectPin(t, pins, "bob", key, PinNew)
}

func TestLoadMissingFileIsEmpty(t *testing.T) {
	path := pinsPathForTest(t)
	expectPin(t, loadPinsForTest(t, path), "bob", make([]byte, 32), PinNew)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat missing pins file: %v", err)
	}
}

func TestLoadCorruptFile(t *testing.T) {
	shortKey, err := json.Marshal(pinFile{Version: pinFileVersion, Pins: map[string][]byte{"bob": make([]byte, 31)}})
	if err != nil {
		t.Fatal(err)
	}
	emptyLogin, err := json.Marshal(pinFile{Version: pinFileVersion, Pins: map[string][]byte{"": make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"garbage":       []byte("garbage"),
		"unknown field": []byte(`{"version":1,"pins":{},"unknown":true}`),
		"wrong version": []byte(`{"version":2,"pins":{}}`),
		"short key":     shortKey,
		"empty login":   emptyLogin,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := pinsPathForTest(t)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			var pins PinStore
			if err := LoadPins(path, &pins); !errors.Is(err, ErrCorruptPins) {
				t.Fatalf("LoadPins = %v, want ErrCorruptPins", err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Fatal("loading changed the corrupt file")
			}
		})
	}
}

func TestPinFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions only")
	}
	path := pinsPathForTest(t)
	pinForTest(t, loadPinsForTest(t, path), "bob", make([]byte, 32))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("pin file mode = %04o, want 0600", mode)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("unexpected files next to pin path: %v", entries)
	}
}

func TestVerifyPeerKey(t *testing.T) {
	tests := []struct {
		name      string
		status    string
		forSender bool
		mutate    func(*api.KeyInfo)
		pin       PinResult
		wantErr   error
	}{
		{name: "active recipient", status: "ACTIVE"},
		{name: "deprecated recipient", status: "DEPRECATED", wantErr: ErrKeyNotUsable},
		{name: "deprecated sender", status: "DEPRECATED", forSender: true},
		{name: "compromised sender", status: "COMPROMISED", forSender: true, wantErr: ErrKeyNotUsable},
		{name: "unknown status", status: "UNKNOWN", wantErr: ErrKeyNotUsable},
		{name: "altered signature", status: "ACTIVE", mutate: func(i *api.KeyInfo) { i.EncPubSig[0] ^= 1 }, wantErr: crypto.ErrBadKeySignature},
		{name: "altered public key", status: "ACTIVE", mutate: func(i *api.KeyInfo) { i.EncPub[0] ^= 1 }, wantErr: crypto.ErrBadKeySignature},
		{name: "altered key ID", status: "ACTIVE", mutate: func(i *api.KeyInfo) { i.KeyID[0] ^= 1 }, wantErr: crypto.ErrBadKeySignature},
		{name: "short public key", status: "ACTIVE", mutate: func(i *api.KeyInfo) { i.EncPub = i.EncPub[:31] }, wantErr: ErrKeyNotUsable},
		{name: "different pin", status: "ACTIVE", pin: PinMismatch, wantErr: ErrPinMismatch},
		{name: "matching pin", status: "ACTIVE", pin: PinMatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pins := loadPinsForTest(t, pinsPathForTest(t))
			var bundle crypto.UserKeyBundle
			bundleForTest(t, &bundle)
			var info api.KeyInfo
			keyInfoForTest(t, &bundle, tt.status, &info)
			if tt.mutate != nil {
				tt.mutate(&info)
			}
			switch tt.pin {
			case PinMatch:
				pinForTest(t, pins, "bob", info.IdentityPub)
			case PinMismatch:
				different := bytes.Clone(info.IdentityPub)
				different[0] ^= 1
				pinForTest(t, pins, "bob", different)
			}

			got := PinMismatch
			err := VerifyPeerKey(&info, "bob", tt.forSender, pins, &got)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("VerifyPeerKey = %v, want %v", err, tt.wantErr)
			}
			if (err == nil || errors.Is(err, ErrPinMismatch)) && got != tt.pin {
				t.Fatalf("pin result = %v, want %v", got, tt.pin)
			}
		})
	}
}

func TestVerifyPeerKeyDoesNotPin(t *testing.T) {
	pins := loadPinsForTest(t, pinsPathForTest(t))
	var bundle crypto.UserKeyBundle
	bundleForTest(t, &bundle)
	var info api.KeyInfo
	keyInfoForTest(t, &bundle, "ACTIVE", &info)
	var got PinResult
	if err := VerifyPeerKey(&info, "bob", false, pins, &got); err != nil {
		t.Fatal(err)
	}
	expectPin(t, pins, "bob", info.IdentityPub, PinNew)
}

func TestIsRevoked(t *testing.T) {
	key, other := make([]byte, 16), bytes.Repeat([]byte{1}, 16)
	if !IsRevoked(key, [][]byte{other, bytes.Clone(key)}) {
		t.Fatal("CRL match was missed")
	}
	for _, crl := range [][][]byte{{other}, {}, nil} {
		if IsRevoked(key, crl) {
			t.Errorf("unexpected CRL match in %v", crl)
		}
	}
}
