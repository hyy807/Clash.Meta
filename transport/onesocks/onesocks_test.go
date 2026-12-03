package onesocks

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
)

const testPassword = "s3cr3t-password"

// TestKdfChain pins the MD5 chain: D0 = empty, Di = MD5(D(i-1) || password).
func TestKdfChain(t *testing.T) {
	first := md5.Sum([]byte(testPassword))
	second := md5.Sum(append(append([]byte(nil), first[:]...), []byte(testPassword)...))
	want := append(append([]byte(nil), first[:]...), second[:]...)[:32]
	if got := Kdf([]byte(testPassword), 32); !bytes.Equal(got, want) {
		t.Fatalf("kdf\n got %x\nwant %x", got, want)
	}
	if got := PasswordKey(testPassword, 16); !bytes.Equal(got, first[:]) {
		t.Fatalf("aes-128 key %x", got)
	}
	hmacSum := md5.Sum([]byte(testPassword + ProtocolSalt))
	if !bytes.Equal(PasswordHMAC(testPassword), hmacSum[:]) {
		t.Fatal("H must be MD5(password + salt), not HMAC-MD5")
	}
	if hex.EncodeToString(PasswordHMAC(testPassword)) != "c1cc3d25e0ac1a4bb6e1a80d04d0a5b5" {
		t.Logf("H = %x", PasswordHMAC(testPassword))
	}
}

func TestParsePadding(t *testing.T) {
	for spec, want := range map[string]PaddingRange{"": {}, "8-64": {8, 64}, "0-1": {0, 1}, "5-5": {}} {
		got, err := ParsePadding(spec)
		if err != nil {
			t.Fatalf("%q: %v", spec, err)
		}
		if got != want {
			t.Fatalf("%q => %+v want %+v", spec, got, want)
		}
	}
	for _, bad := range []string{"8", "8-", "a-b", "1-2-3", "-5", "1-300"} {
		if _, err := ParsePadding(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// TestDialAgainstFakeServer checks the request block, the encrypted address and
// that one CTR counter survives several writes without resetting.
func TestDialAgainstFakeServer(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()

	key := PasswordKey(testPassword, 16)
	hmacSum := PasswordHMAC(testPassword)
	paddingRange := PaddingRange{Min: 4, Max: 5}
	address, err := encodeTestAddress()
	if err != nil {
		t.Fatal(err)
	}

	serverDone := make(chan error, 1)
	go func() {
		var head [2]byte
		if _, err := io.ReadFull(serverSide, head[:]); err != nil {
			serverDone <- err
			return
		}
		if head[0] != FrameMagic || head[1] != 4 {
			serverDone <- errUnexpected("header")
			return
		}
		rest := make([]byte, 4+16+1+16)
		if _, err := io.ReadFull(serverSide, rest); err != nil {
			serverDone <- err
			return
		}
		if !bytes.Equal(rest[4:20], hmacSum) {
			serverDone <- errUnexpected("H")
			return
		}
		if rest[20] != 16 {
			serverDone <- errUnexpected("iv length marker")
			return
		}
		readStream, err := NewCTR(key, rest[21:37])
		if err != nil {
			serverDone <- err
			return
		}
		cipherAddress := make([]byte, len(address))
		if _, err := io.ReadFull(serverSide, cipherAddress); err != nil {
			serverDone <- err
			return
		}
		plain := make([]byte, len(cipherAddress))
		readStream.XORKeyStream(plain, cipherAddress)
		if !bytes.Equal(plain, address) {
			serverDone <- errUnexpected("address")
			return
		}
		// First payload chunk continues the same keystream.
		first := make([]byte, 5)
		if _, err := io.ReadFull(serverSide, first); err != nil {
			serverDone <- err
			return
		}
		readStream.XORKeyStream(first, first)
		if string(first) != "hello" {
			serverDone <- errUnexpected("payload")
			return
		}
		// Server response block with its own IV, then encrypted data.
		serverIV := make([]byte, IVSize)
		rand.Read(serverIV)
		header, err := BuildHeader(hmacSum, 0, serverIV)
		if err != nil {
			serverDone <- err
			return
		}
		if _, err = serverSide.Write(header); err != nil {
			serverDone <- err
			return
		}
		writeStream, err := NewCTR(key, serverIV)
		if err != nil {
			serverDone <- err
			return
		}
		encrypted := make([]byte, 5)
		writeStream.XORKeyStream(encrypted, []byte("world"))
		_, err = serverSide.Write(encrypted)
		serverDone <- err
	}()

	conn, err := Dial(clientSide, key, hmacSum, paddingRange, address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 16)
	n, err := conn.Read(buffer)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if string(buffer[:n]) != "world" {
		t.Fatalf("reply %q", buffer[:n])
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

type errUnexpected string

func (e errUnexpected) Error() string { return "unexpected " + string(e) }

func encodeTestAddress() ([]byte, error) {
	encoded := []byte{0x03, 0x0b}
	encoded = append(encoded, []byte("example.com")...)
	encoded = append(encoded, 0x01, 0xbb)
	return encoded, nil
}
