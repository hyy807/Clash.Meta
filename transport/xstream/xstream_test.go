package xstream

import (
	"bytes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/hex"
	"testing"
)

const (
	testSeed = "0011223344556677889900aabbccddee"
	testKey  = "aabbccddeeff00112233445566778899"
)

func testConfig() Config {
	return Config{Seed: testSeed, ExtraHex: testKey, FakeTCPHex: "16030100f0010000"}
}

// TestFirstBlockLayout pins the opening flight: decoy, H = MD5(seed+salt), extra
// key, 0x10 marker, IV, then the address encrypted with the same keystream.
func TestFirstBlockLayout(t *testing.T) {
	address := []byte{0x03, 0x0b}
	address = append(address, []byte("example.com")...)
	address = append(address, 0x01, 0xbb)

	first, stream, _, ivOffset, err := BuildFirstBlock(testConfig(), address)
	if err != nil {
		t.Fatal(err)
	}
	extra, _ := hex.DecodeString(testKey)
	if want := FakeHeaderLength + 16 + len(extra); ivOffset != want {
		t.Fatalf("ivOffset %d want %d", ivOffset, want)
	}
	if !bytes.Equal(first[:len("16030100f0010000")/2], []byte{0x16, 0x03, 0x01, 0x00, 0xf0, 0x01, 0x00, 0x00}) {
		t.Fatalf("decoy not copied: %x", first[:8])
	}
	sum := md5.Sum([]byte(testSeed + Salt))
	if !bytes.Equal(first[FakeHeaderLength:FakeHeaderLength+16], sum[:]) {
		t.Fatalf("token mismatch: %x", first[FakeHeaderLength:FakeHeaderLength+16])
	}
	if !bytes.Equal(first[FakeHeaderLength+16:ivOffset], extra) {
		t.Fatalf("extra key mismatch")
	}
	if first[ivOffset] != IVLength {
		t.Fatalf("marker %d", first[ivOffset])
	}
	if len(first) != ivOffset+1+IVLength+len(address) {
		t.Fatalf("first block length %d", len(first))
	}

	// The stream already advanced past the address; decrypting with a fresh CTR
	// built from the same IV must return the plaintext address.
	iv := first[ivOffset+1 : ivOffset+1+IVLength]
	block, err := Block(testSeed)
	if err != nil {
		t.Fatal(err)
	}
	replay := cipher.NewCTR(block, iv)
	decrypted := make([]byte, len(address))
	replay.XORKeyStream(decrypted, first[ivOffset+1+IVLength:])
	if !bytes.Equal(decrypted, address) {
		t.Fatalf("address\n got %x\nwant %x", decrypted, address)
	}
	_ = stream
}

func TestParsePassword(t *testing.T) {
	seed, extra, err := ParsePassword(" seed : aabb ")
	if err != nil || seed != "seed" || extra != "aabb" {
		t.Fatalf("%q %q %v", seed, extra, err)
	}
	for _, bad := range []string{"no-colon", ":aabb", "seed:zz"} {
		if _, _, err = ParsePassword(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
