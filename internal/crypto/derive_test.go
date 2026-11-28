package crypto

import (
	"errors"
	"testing"
)

func TestDeriveMasterKey(t *testing.T) {
	password := []byte("correct horse battery staple")

	var salt1, salt2 [SaltSize]byte
	if err := fillRand(salt1[:]); err != nil {
		t.Fatal(err)
	}
	if err := fillRand(salt2[:]); err != nil {
		t.Fatal(err)
	}

	var key1, key2, key3 [32]byte

	err := DeriveMasterKey(password, salt1[:], &key1)
	if err != nil {
		t.Fatal(err)
	}

	err = DeriveMasterKey(password, salt1[:], &key2)
	if err != nil {
		t.Fatal(err)
	}

	err = DeriveMasterKey(password, salt2[:], &key3)
	if err != nil {
		t.Fatal(err)
	}

	if key1 != key2 {
		t.Fatal("same password and salt produced different keys")
	}
	if key1 == key3 {
		t.Fatal("same password and different salts produced identical keys")
	}
}

func TestDeriveMasterKeyBadSalt(t *testing.T) {
	var key [32]byte

	err := DeriveMasterKey([]byte("password"), make([]byte, SaltSize-1), &key)
	if !errors.Is(err, ErrBadSalt) {
		t.Fatalf("expected ErrBadSalt, got %v", err)
	}
	if key != ([32]byte{}) {
		t.Fatal("key changed after rejecting an invalid salt")
	}
}
