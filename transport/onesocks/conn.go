package onesocks

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"sync"
)

// Conn is the OneSocks stream: the request block and the destination address
// are written once by Dial, writes are encrypted with the outbound CTR stream,
// and the server block is read lazily on the first Read so neither side waits
// for the other.
type Conn struct {
	net.Conn
	key         []byte
	hmac        []byte
	writeStream cipher.Stream
	readStream  cipher.Stream
	writeAccess sync.Mutex
	readAccess  sync.Mutex
	blockRead   bool
}

// Dial writes 01||P||padding||H||0x10||IV followed by the encrypted destination
// address and returns the stream wrapper. It never waits for the server block:
// the reference server only answers once the client has sent payload, so
// blocking here would deadlock both sides.
func Dial(rawConn net.Conn, key []byte, hmac []byte, paddingRange PaddingRange, address []byte) (*Conn, error) {
	iv, err := RandomIV()
	if err != nil {
		return nil, err
	}
	stream, err := NewCTR(key, iv)
	if err != nil {
		return nil, err
	}
	header, err := BuildHeader(hmac, paddingRange.Pick(), iv)
	if err != nil {
		return nil, err
	}
	encryptedAddress := make([]byte, len(address))
	stream.XORKeyStream(encryptedAddress, address)
	request := make([]byte, 0, len(header)+len(encryptedAddress))
	request = append(request, header...)
	request = append(request, encryptedAddress...)
	if _, err = rawConn.Write(request); err != nil {
		return nil, err
	}
	return &Conn{
		Conn:        rawConn,
		key:         key,
		hmac:        hmac,
		writeStream: stream,
	}, nil
}

func (c *Conn) Read(buffer []byte) (int, error) {
	c.readAccess.Lock()
	defer c.readAccess.Unlock()
	if !c.blockRead {
		if err := c.readBlock(); err != nil {
			return 0, err
		}
	}
	n, err := c.Conn.Read(buffer)
	if n > 0 {
		c.readStream.XORKeyStream(buffer[:n], buffer[:n])
	}
	return n, err
}

func (c *Conn) Write(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	encrypted := make([]byte, len(buffer))
	c.writeStream.XORKeyStream(encrypted, buffer)
	if err := writeFull(c.Conn, encrypted); err != nil {
		return 0, err
	}
	return len(buffer), nil
}

// readBlock consumes 01 || P || padding || H || 0x10 || IV from the server.
func (c *Conn) readBlock() error {
	var head [2]byte
	if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
		return err
	}
	if head[0] != FrameMagic {
		return errors.New("onesocks: unexpected response magic")
	}
	padding := int(head[1])
	rest := make([]byte, padding+HeaderHMACSize+1+IVSize)
	if _, err := io.ReadFull(c.Conn, rest); err != nil {
		return err
	}
	responseHMAC := rest[padding : padding+HeaderHMACSize]
	if !bytes.Equal(responseHMAC, c.hmac) {
		return errors.New("onesocks: response hmac mismatch")
	}
	if int(rest[padding+HeaderHMACSize]) != IVSize {
		return errors.New("onesocks: unexpected response iv length")
	}
	iv := rest[padding+HeaderHMACSize+1 : padding+HeaderHMACSize+1+IVSize]
	stream, err := NewCTR(c.key, iv)
	if err != nil {
		return err
	}
	c.readStream = stream
	c.blockRead = true
	return nil
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
