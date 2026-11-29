package crypto

import "testing"

func TestDeriveAuthKey(t *testing.T) {
	var master1, master2 [32]byte
	if err := fillRand(master1[:]); err != nil {
		t.Fatalf("fillRand master1: %v", err)
	}
	if err := fillRand(master2[:]); err != nil {
		t.Fatalf("fillRand master2: %v", err)
	}

	var auth1, auth2, auth3 [32]byte

	if err := DeriveAuthKey(&master1, &auth1); err != nil {
		t.Fatalf("derive auth1: %v", err)
	}
	if err := DeriveAuthKey(&master1, &auth2); err != nil {
		t.Fatalf("derive auth2: %v", err)
	}
	if err := DeriveAuthKey(&master2, &auth3); err != nil {
		t.Fatalf("derive auth3: %v", err)
	}

	if auth1 != auth2 {
		t.Fatal("auth1 and auth2 must be equal")
	}
	if auth1 == auth3 {
		t.Fatal("auth1 and auth3 must differ")
	}
	if auth1 == master1 {
		t.Fatal("auth1 must differ from master1")
	}
}
