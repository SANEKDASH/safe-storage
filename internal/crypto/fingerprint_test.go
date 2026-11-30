package crypto

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestFingerprintFormat(t *testing.T) {
	var b UserKeyBundle
	newBundleForTest(t, &b)
	var fp string
	Fingerprint(b.IdentityPub, &fp)
	if len(fp) != 79 {
		t.Fatalf("fingerprint length = %d, want 79", len(fp))
	}
	for i, c := range fp {
		if i%5 == 4 {
			if c != ' ' {
				t.Fatalf("fingerprint character %d = %q, want space", i, c)
			}
		} else if !strings.ContainsRune("0123456789ABCDEF", c) {
			t.Fatalf("fingerprint character %d = %q, want uppercase hex", i, c)
		}
	}
}

func TestFingerprintDeterministicAndDistinct(t *testing.T) {
	var a, b UserKeyBundle
	newBundleForTest(t, &a)
	newBundleForTest(t, &b)
	var first, second, other string
	Fingerprint(a.IdentityPub, &first)
	Fingerprint(a.IdentityPub, &second)
	Fingerprint(b.IdentityPub, &other)
	if first != second || first == other {
		t.Fatal("fingerprint must be stable for the same key and differ across keys")
	}
	if FingerprintsEqual(first, hex.EncodeToString(a.IdentityPub)) {
		t.Fatal("fingerprint matches raw key hex")
	}
}

func TestFingerprintKnownAnswer(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	const want = "C313 E8A5 7C63 6A38 978B 3869 A0B5 D565 D8EB 53AC ED4D ADC3 43D2 D7F4 0056 0AF8"
	var got string
	Fingerprint(key[:], &got)
	if got != want {
		t.Fatalf("Fingerprint = %q, want %q", got, want)
	}
}

func TestFingerprintsEqual(t *testing.T) {
	const fp = "ABCD 1234"
	for _, other := range []string{fp, strings.ToLower(fp), strings.ReplaceAll(fp, " ", "")} {
		if !FingerprintsEqual(fp, other) {
			t.Errorf("%q should match %q", other, fp)
		}
	}
	for _, pair := range [][2]string{{fp, "ABCD 1235"}, {"", fp}, {"", ""}} {
		if FingerprintsEqual(pair[0], pair[1]) {
			t.Errorf("%q should differ from %q", pair[0], pair[1])
		}
	}
}
