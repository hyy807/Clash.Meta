package lightxtreme

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"testing"
)

func TestAuthVectors(t *testing.T) {
	for _, v := range []struct {
		marker   uint8
		second   int64
		expected string
	}{
		{3, 1791000755843, "00112233445566778899aabbccddeeff0011327abbf617568899ab1b332b507c"},
		{3, 1791000757155, "00112233445566778899aabbccddeeff0011327abbf617568899ab1b332b2d5c"},
		{1, 1791000755843, "00112233445566778899aabbccddeeff0011327abbf617688899ab1b332b507c"},
	} {
		c := timestampCache{initialized: true, first: 1791000755843}
		auth := c.auth("00112233445566778899AABBCCDDEEFF", v.marker, func() int64 { return v.second })
		if hex.EncodeToString(auth[:]) != v.expected {
			t.Fatalf("auth %x want %s", auth, v.expected)
		}
	}
}

func TestFallbackAndCache(t *testing.T) {
	var c timestampCache
	for _, password := range []string{"dummy-password", "zz112233445566778899aabbccddeeff", "00112233445566778899aabbccddee", ""} {
		if c.auth(password, 3, func() int64 { t.Fatal("fallback read clock"); return 0 }) != sha256.Sum256([]byte(password)) {
			t.Fatal("fallback mismatch")
		}
	}
	if c.initialized {
		t.Fatal("fallback initialised the cache")
	}
	password := "00112233445566778899aabbccddeeff"
	a := c.auth(password, 0, func() int64 { return 100 })
	b := c.auth(password, 0, func() int64 { return 200 })
	if !bytes.Equal(a[16:24], b[16:24]) || bytes.Equal(a[24:], b[24:]) {
		t.Fatal("timestamp cache not used")
	}
	if c.first != 100 {
		t.Fatal("first timestamp changed")
	}
}

type sinkConn struct {
	net.Conn
	bytes.Buffer
	limit int
}

func (c *sinkConn) Read(p []byte) (int, error) { return c.Buffer.Read(p) }

func (c *sinkConn) Write(p []byte) (int, error) {
	if c.limit > 0 && len(p) > c.limit {
		p = p[:c.limit]
	}
	return c.Buffer.Write(p)
}

func TestSplitAndShortWrites(t *testing.T) {
	var auth [32]byte
	for i := range auth {
		auth[i] = byte(i + 1)
	}
	sink := &sinkConn{limit: 5}
	conn := WrapAuth(sink, auth)
	input := bytes.Repeat([]byte{0xee}, 70)
	original := bytes.Clone(input)
	for offset := 0; offset < len(input); {
		end := offset + 11
		if end > len(input) {
			end = len(input)
		}
		n, err := conn.Write(input[offset:end])
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
		offset += n
	}
	expected := append(append([]byte(nil), auth[:]...), input[32:]...)
	if !bytes.Equal(sink.Bytes(), expected) || !bytes.Equal(input, original) {
		t.Fatal("write corrupted data or the caller buffer")
	}
}
