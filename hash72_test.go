package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// synthetic GUID and locally generated vectors, so the committed tests carry no real device
// identifier. regenerate with: go run . -rnd HEX24 0102030405060708
var ivVectors = []struct {
	name string
	rnd  string
	iv   string
}{
	{"all-zero rnd", "000000000000000000000000", "1096b88ff4899b7881781faa5eaad5fd"},
	{"low rnd", "00112233445566778899aabb", "447e5140f0721387928733d59fd60028"},
	{"high rnd", "deadbeefcafebabefaced000", "5124c07378d49965525737be9d764f27"},
}

func TestIV(t *testing.T) {
	guid := mustHex(t, "0102030405060708")
	for _, tc := range ivVectors {
		got := IV(guid, mustHex(t, tc.rnd))
		if want := mustHex(t, tc.iv); string(got) != string(want) {
			t.Errorf("%s: iv = %x, want %x", tc.name, got, want)
		}
	}
}

// the IV must not depend on the digest, and the signature must decrypt back to digest||rnd
// under the public key. both hold for any guid, so no device-specific data is needed.
func TestStructure(t *testing.T) {
	guid := mustHex(t, "0102030405060708")
	rnd := mustHex(t, "0123456789abcdef01234567")
	d1 := mustHex(t, "1111111111111111111111111111111111111111")
	d2 := mustHex(t, "2222222222222222222222222222222222222222")

	iv1 := IV(guid, rnd)
	iv2 := IV(guid, rnd)
	if string(iv1) != string(iv2) {
		t.Errorf("IV changed between calls")
	}

	for _, dg := range [][]byte{d1, d2} {
		sig := Sign(guid, dg, rnd)
		if len(sig) != 46 {
			t.Fatalf("signature length %d, want 46", len(sig))
		}
		if sig[0] != 1 || sig[1] != 0 {
			t.Errorf("bad header %x", sig[:2])
		}
		if string(sig[2:14]) != string(rnd) {
			t.Errorf("rnd not embedded verbatim")
		}
		ct := sig[14:]
		block, err := aes.NewCipher(pubKey)
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, 32)
		cipher.NewCBCDecrypter(block, iv1).CryptBlocks(plain, ct)
		if string(plain) != string(dg)+string(rnd) {
			t.Errorf("signature does not decrypt to digest||rnd")
		}
	}
}

// ihash.marcan.st generates a (rnd, iv) pair from any 16-char hex guid, so these are third-party
// known-answer vectors that carry no real device data. captured by posting the guid to
// https://ihash.marcan.st/ and reading rnd at offset 26 and iv at offset 38 of the HashInfo file.
var ihashVectors = []struct{ guid, rnd, iv string }{
	{"5a7fe5ad5552ef59", "ffb3cd8eb41e457aa67268c5", "0db77cb1658f0eb2458600a7c1a8599f"},
	{"9e7a452ee736622b", "eb868069247e785b1422dce1", "776826c67a391d4b1536d04dd50f715b"},
	{"9da6ccc3e3946ad5", "95b85d84533f76266b688bf3", "dca8a345b421a1134f081f4513329004"},
	{"46f4dc66f6589f63", "8a857eb9c8fd1f88fcb4b68d", "5afa3d1af99cc8f4be44ba7f35a68072"},
	{"1049ebd17d982c73", "e66cc117ec78c14efcd8feb7", "2e2d25c94c2ccdc4af4b95ead6860b47"},
	{"5a87c91dd12a2272", "7871767413c336efcb6b61a0", "e4f97c7ec84683d6b091085dc3361184"},
}

func TestIhashVectors(t *testing.T) {
	for _, v := range ihashVectors {
		got := IV(mustHex(t, v.guid), mustHex(t, v.rnd))
		if want := mustHex(t, v.iv); string(got) != string(want) {
			t.Errorf("%s: iv = %x, want %x", v.guid, got, want)
		}
	}
}

// the HashInfo builder must reproduce, byte for byte, what ihash.marcan.st downloads for the
// same guid, rnd and iv - including the 6-byte "HASHv0" header libgpod requires.
func TestHashInfo(t *testing.T) {
	guid := mustHex(t, "0102030405060708")
	rnd := mustHex(t, "98b6fdc119a68e85b8124237")
	iv := mustHex(t, "c7340b82487d8e757b7f2805f3111376")
	want := mustHex(t, "484153487630"+"0102030405060708"+"000000000000000000000000"+
		"98b6fdc119a68e85b8124237"+"c7340b82487d8e757b7f2805f3111376")
	got := HashInfo(guid, rnd, iv)
	if len(got) != 54 {
		t.Fatalf("hashinfo length %d, want 54", len(got))
	}
	if string(got) != string(want) {
		t.Errorf("hashinfo = %x, want %x", got, want)
	}
}

func TestBuildCBK(t *testing.T) {
	guid := mustHex(t, "0102030405060708")
	rnd := mustHex(t, "000102030405060708090a0b")
	for _, size := range []int{1, 1023, 1024, 1025, 4096} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i * 7)
		}
		cbk := BuildCBK(guid, data, rnd)

		list := blockHashes(data)
		nblocks := (size + cbkBlockSize - 1) / cbkBlockSize
		if len(list) != nblocks*sha1.Size {
			t.Fatalf("size %d: block list %d bytes, want %d", size, len(list), nblocks*sha1.Size)
		}
		if len(cbk) != 46+sha1.Size+len(list) {
			t.Fatalf("size %d: cbk %d bytes, want %d", size, len(cbk), 46+sha1.Size+len(list))
		}
		digest := sha1.Sum(list)
		if string(cbk[46:66]) != string(digest[:]) {
			t.Errorf("size %d: cbk digest is not the sha1 of the block list", size)
		}
		if string(cbk[66:]) != string(list) {
			t.Errorf("size %d: cbk does not end with the block list", size)
		}
		if sig := cbk[:46]; sig[0] != 1 || sig[1] != 0 || string(sig[2:14]) != string(rnd) {
			t.Errorf("size %d: bad signature header %x", size, sig[:2])
		}
		// the signature must decrypt back to digest || rnd under the public key
		block, err := aes.NewCipher(pubKey)
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, 32)
		cipher.NewCBCDecrypter(block, IV(guid, rnd)).CryptBlocks(plain, cbk[14:46])
		if string(plain) != string(digest[:])+string(rnd) {
			t.Errorf("size %d: signature does not decrypt to digest||rnd", size)
		}
	}
}

// third-party pairs from apple's itunes or MusicBee on a real device are the strongest external
// check, but they belong to a specific real device and are not committed. set HASH72_VECTORS to
// a json file of {name, guid, rnd, iv} entries to enable them.
func TestThirdPartyPairs(t *testing.T) {
	path := os.Getenv("HASH72_VECTORS")
	if path == "" {
		path = "thirdparty_vectors.json"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skip("no third-party vectors at " + path)
	}
	type vec struct {
		Name string `json:"name"`
		Guid string `json:"guid"`
		Rnd  string `json:"rnd"`
		IV   string `json:"iv"`
	}
	var vs []vec
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatalf("bad vectors file: %v", err)
	}
	for _, v := range vs {
		got := IV(mustHex(t, v.Guid), mustHex(t, v.Rnd))
		if want := mustHex(t, v.IV); string(got) != string(want) {
			t.Errorf("%s: iv = %x, want %x", v.Name, got, want)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
