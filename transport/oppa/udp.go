package oppa

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// UDPConn is a UDP-over-TLS data channel. Writes are serialised so two frames can
// never interleave; reads are serialised because the channel has a single reader.
type UDPConn struct {
	conn        net.Conn
	channel     []byte
	writeAccess sync.Mutex
	readAccess  sync.Mutex
	closeOnce   sync.Once
}

// NewUDPConn wraps a channel connection whose frames carry channel (an encoded
// SOCKS address identifying this session's socket).
func NewUDPConn(conn net.Conn, channel []byte) *UDPConn {
	return &UDPConn{conn: conn, channel: channel}
}

// WriteFrame encodes and writes one UDP data frame to destination (encoded).
func (c *UDPConn) WriteFrame(payload []byte, destination []byte) error {
	frame, err := EncodeUDPFrame(c.channel, destination, payload)
	if err != nil {
		return err
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return writeFull(c.conn, frame)
}

// ReadPacket reads one frame and returns the raw encoded addresses plus payload.
// The payload is appended to buffer when it fits, otherwise the excess is
// discarded so the stream stays aligned.
func (c *UDPConn) ReadPacket(buffer []byte) (channel []byte, destination []byte, payload []byte, err error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	var rawLength [2]byte
	if _, err = io.ReadFull(c.conn, rawLength[:]); err != nil {
		return nil, nil, nil, err
	}
	bodyLength := int(binary.BigEndian.Uint16(rawLength[:]))
	if bodyLength == 0 || bodyLength > MaxUDPBody {
		return nil, nil, nil, ErrFrameTooLarge
	}
	body := make([]byte, bodyLength)
	if _, err = io.ReadFull(c.conn, body); err != nil {
		return nil, nil, nil, err
	}
	channel, destination, payload, err = DecodeUDPFrame(body)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(payload) > len(buffer) && len(buffer) > 0 {
		payload = payload[:len(buffer)]
	}
	return channel, destination, payload, nil
}

func (c *UDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	_, destination, payload, err := c.ReadPacket(p)
	if err != nil {
		return 0, nil, err
	}
	copied := copy(p, payload)
	return copied, &encodedAddr{raw: destination}, nil
}

func (c *UDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := encodeNetAddr(addr)
	if destination == nil {
		return 0, ErrInvalidAddress
	}
	if err := c.WriteFrame(p, destination); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *UDPConn) Close() error {
	var err error
	c.closeOnce.Do(func() { err = c.conn.Close() })
	return err
}

func (c *UDPConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *UDPConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *UDPConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *UDPConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *UDPConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// encodedAddr carries an already SOCKS5-encoded destination back to the caller.
type encodedAddr struct{ raw []byte }

func (a *encodedAddr) Network() string { return "udp" }
func (a *encodedAddr) String() string  { return "oppa:encoded" }
func (a *encodedAddr) Raw() []byte     { return append([]byte(nil), a.raw...) }

// encodeNetAddr converts a net.Addr produced by mihomo into a SOCKS5 address.
func encodeNetAddr(addr net.Addr) []byte {
	if addr == nil {
		return nil
	}
	if raw, ok := addr.(*encodedAddr); ok {
		return raw.raw
	}
	switch value := addr.(type) {
	case *net.UDPAddr:
		ip := value.IP
		if ipv4 := ip.To4(); ipv4 != nil {
			encoded := []byte{0x01}
			encoded = append(encoded, ipv4...)
			return binary.BigEndian.AppendUint16(encoded, uint16(value.Port))
		}
		if ipv6 := ip.To16(); ipv6 != nil {
			encoded := []byte{0x04}
			encoded = append(encoded, ipv6...)
			return binary.BigEndian.AppendUint16(encoded, uint16(value.Port))
		}
	}
	return nil
}

var (
	_ net.PacketConn = (*UDPConn)(nil)
	_                = errors.New
)
