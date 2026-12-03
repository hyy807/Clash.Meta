package oppa

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/transport/privaddr"
)

const testPassword = "0123456789abcdef0123456789abcdef"

func TestPasswordLength(t *testing.T) {
	if err := ValidatePassword(testPassword); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "short", testPassword + "x"} {
		if err := ValidatePassword(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// TestRequestBytes pins the exact stream header: raw 32 byte password, command,
// SOCKS address. The password must not be hashed or hex encoded.
func TestRequestBytes(t *testing.T) {
	address, err := privaddr.Encode(netipZero(), "capture.invalid", 18082)
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	if err = WriteRequest(&buffer, testPassword, CommandTCP, address); err != nil {
		t.Fatal(err)
	}
	want := hex.EncodeToString([]byte(testPassword)) + "01" + "030f" + hex.EncodeToString([]byte("capture.invalid")) + "46a2"
	if got := hex.EncodeToString(buffer.Bytes()); got != want {
		t.Fatalf("request\n got %s\nwant %s", got, want)
	}
}

func TestUDPFrameRoundTrip(t *testing.T) {
	channel, err := privaddr.Encode(netipZero(), "", 55123)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := privaddr.Encode(netipZero(), "", 53)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := EncodeUDPFrame(channel, destination, []byte("dns-query"))
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) < 2 || int(frame[0])<<8|int(frame[1]) != len(frame)-2 {
		t.Fatalf("bad length prefix: %x", frame[:2])
	}
	gotChannel, gotDestination, payload, err := DecodeUDPFrame(frame[2:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotChannel, channel) || !bytes.Equal(gotDestination, destination) || string(payload) != "dns-query" {
		t.Fatalf("decoded %x %x %q", gotChannel, gotDestination, payload)
	}
}

func TestUDPFrameTooLarge(t *testing.T) {
	channel, _ := privaddr.Encode(netipZero(), "", 1)
	destination, _ := privaddr.Encode(netipZero(), "", 2)
	if _, err := EncodeUDPFrame(channel, destination, make([]byte, MaxUDPBody)); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func netipZero() netip.Addr { return netip.MustParseAddr("1.2.3.4") }
