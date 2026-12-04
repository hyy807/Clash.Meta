package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/onesocks"
	"github.com/metacubex/mihomo/transport/privaddr"
)

// OneSocks implements the Heysocks `type: os` outbound: password protected
// AES-CTR framing over a plain TCP connection. There is no TLS front door, so
// the transport is reachable from any source address.
type OneSocks struct {
	*Base
	option  *OneSocksOption
	key     []byte
	hmac    []byte
	padding onesocks.PaddingRange
}

type OneSocksOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Server     string `proxy:"server"`
	Port       int    `proxy:"port"`
	Password   string `proxy:"password"`
	Cipher     string `proxy:"cipher,omitempty"`
	PaddingLen string `proxy:"padding-len,omitempty"`
	UDP        bool   `proxy:"udp,omitempty"`
}

func NewOneSocks(option OneSocksOption) (*OneSocks, error) {
	if option.Password == "" {
		return nil, errors.New("onesocks: password is required")
	}
	keySize, err := onesocks.CipherKeySize(option.Cipher)
	if err != nil {
		return nil, err
	}
	paddingRange, err := onesocks.ParsePadding(option.PaddingLen)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &OneSocks{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.OneSocks,
			ProviderName: option.ProviderName,
			UDP:          false, // UDP framing is not implemented, never advertise it
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:  &option,
		key:     onesocks.PasswordKey(option.Password, keySize),
		hmac:    onesocks.PasswordHMAC(option.Password),
		padding: paddingRange,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

// DialContext implements C.ProxyAdapter
func (o *OneSocks) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := o.dialer.DialContext(ctx, "tcp", o.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", o.addr, err)
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	address, err := privaddr.Encode(metadata.DstIP, metadata.Host, metadata.DstPort)
	if err != nil {
		return nil, err
	}
	streamConn, err := onesocks.Dial(c, o.key, o.hmac, o.padding, address)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", o.addr, err)
	}
	return NewConn(streamConn, o), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (o *OneSocks) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("onesocks: UDP is not implemented")
}

// SupportUDP implements C.ProxyAdapter
func (o *OneSocks) SupportUDP() bool {
	return false
}

// ProxyInfo implements C.ProxyAdapter
func (o *OneSocks) ProxyInfo() C.ProxyInfo {
	info := o.Base.ProxyInfo()
	info.DialerProxy = o.option.DialerProxy
	return info
}

var _ C.ProxyAdapter = (*OneSocks)(nil)
