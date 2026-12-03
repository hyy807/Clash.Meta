package outbound

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/xstream"
)

// TestHeysocksAdapterDial proves the adapter writes the reference first block:
// decoy region, token, extra key, marker, IV and an encrypted destination that
// the peer can decrypt with the same keystream.
func TestHeysocksAdapterDial(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const seed = "0011223344556677889900aabbccddee"
	const extra = "aabbccddeeff00112233445566778899"
	const decoy = "16030100f0010000"

	received := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			received <- acceptErr
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		extraKey, _ := hexDecode(extra)
		ivOffset := xstream.FakeHeaderLength + 16 + len(extraKey)
		header := make([]byte, ivOffset+1+xstream.IVLength)
		if _, readErr := io.ReadFull(conn, header); readErr != nil {
			received <- readErr
			return
		}
		if !bytes.Equal(header[xstream.FakeHeaderLength:xstream.FakeHeaderLength+16], xstream.TokenHMAC(seed)) {
			received <- errString("token mismatch")
			return
		}
		if !bytes.Equal(header[xstream.FakeHeaderLength+16:ivOffset], extraKey) {
			received <- errString("extra key mismatch")
			return
		}
		if header[ivOffset] != xstream.IVLength {
			received <- errString("marker mismatch")
			return
		}
		block, blockErr := xstream.Block(seed)
		if blockErr != nil {
			received <- blockErr
			return
		}
		readStream := cipher.NewCTR(block, header[ivOffset+1:])
		address := make([]byte, 7)
		if _, readErr := io.ReadFull(conn, address); readErr != nil {
			received <- readErr
			return
		}
		plain := make([]byte, len(address))
		readStream.XORKeyStream(plain, address)
		want := []byte{0x01, 1, 1, 1, 1, 0x00, 0x50}
		if !bytes.Equal(plain, want) {
			received <- errString("address mismatch")
			return
		}
		// payload continues the same keystream
		payload := make([]byte, 5)
		if _, readErr := io.ReadFull(conn, payload); readErr != nil {
			received <- readErr
			return
		}
		readStream.XORKeyStream(payload, payload)
		if string(payload) != "hello" {
			received <- errString("payload keystream reset between writes")
			return
		}
		received <- nil
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	instance, err := NewHeysocks(HeysocksOption{
		BasicOption: BasicOption{},
		Name:        "hs",
		Server:      "127.0.0.1",
		Port:        port,
		Password:    seed + ":" + extra,
		FakeNetTCP:  decoy,
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata := &C.Metadata{NetWork: C.TCP, DstIP: netip.MustParseAddr("1.1.1.1"), DstPort: 80}
	conn, err := instance.DialContext(context.Background(), metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err = <-received; err != nil {
		t.Fatal(err)
	}
}

// TestOppaAdapterDial proves the TLS path and the raw header bytes: exactly the
// 32 byte password, command 0x01, then the SOCKS address, no padding at all.
func TestOppaAdapterDial(t *testing.T) {
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	const password = "0123456789abcdef0123456789abcdef"
	received := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			received <- acceptErr
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		header := make([]byte, 32+1+7)
		if _, readErr := io.ReadFull(conn, header); readErr != nil {
			received <- readErr
			return
		}
		if string(header[:32]) != password {
			received <- errString("auth is not the raw password")
			return
		}
		if header[32] != 0x01 {
			received <- errString("command mismatch")
			return
		}
		want := []byte{0x01, 8, 8, 8, 8, 0x01, 0xbb}
		if !bytes.Equal(header[33:], want) {
			received <- errString("address mismatch")
			return
		}
		received <- nil
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	instance, err := NewOppa(OppaOption{
		BasicOption: BasicOption{},
		Name:        "oppa",
		Server:      "127.0.0.1",
		Port:        port,
		Password:    password,
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata := &C.Metadata{NetWork: C.TCP, DstIP: netip.MustParseAddr("8.8.8.8"), DstPort: 443}
	conn, err := instance.DialContext(context.Background(), metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = <-received; err != nil {
		t.Fatal(err)
	}
	_ = binary.BigEndian
}

type errString string

func (e errString) Error() string { return string(e) }

func hexDecode(value string) ([]byte, error) {
	out := make([]byte, len(value)/2)
	for i := 0; i < len(out); i++ {
		var b byte
		for j := 0; j < 2; j++ {
			c := value[i*2+j]
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= c - '0'
			case c >= 'a' && c <= 'f':
				b |= c - 'a' + 10
			case c >= 'A' && c <= 'F':
				b |= c - 'A' + 10
			}
		}
		out[i] = b
	}
	return out, nil
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
