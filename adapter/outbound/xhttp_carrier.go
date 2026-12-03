package outbound

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"

	"github.com/metacubex/http"
	M "github.com/metacubex/sing/common/metadata"
	SN "github.com/metacubex/sing/common/network"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/mihomo/transport/xhttp"
)

// AnyTLSTransportOption is the carrier an AnyTLS outbound can ride on. Only
// `xhttp` is meaningful: the vendor puts AnyTLS frames inside an XHTTP stream so
// the TLS handshake belongs to the carrier, not to AnyTLS.
type AnyTLSTransportOption struct {
	Type     string                 `proxy:"type,omitempty"`
	Path     string                 `proxy:"path,omitempty"`
	Host     string                 `proxy:"host,omitempty"`
	Mode     string                 `proxy:"mode,omitempty"`
	Headers  map[string]string      `proxy:"headers,omitempty"`
	ObfsKey  string                 `proxy:"obfs-key,omitempty"`
	Download *XHTTPDownloadSettings `proxy:"download,omitempty"`
}

// carrierDialer adapts an xhttp client into the sing dialer AnyTLS expects: every
// call opens a fresh carrier stream, the destination is always the same server.
type carrierDialer struct {
	client *xhttp.Client
}

func (d *carrierDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return d.client.Dial(ctx)
}

func (d *carrierDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

var _ SN.Dialer = (*carrierDialer)(nil)

// newXHTTPCarrier builds the XHTTP client used as an AnyTLS carrier. The carrier
// terminates TLS itself, so AnyTLS must be told to reuse the returned conn.
func newXHTTPCarrier(dialer C.Dialer, addr string, tlsConfig *vmess.TLSConfig, option *AnyTLSTransportOption) (*xhttp.Client, error) {
	if option == nil || option.Type != "xhttp" {
		return nil, errors.New("anytls: only transport type xhttp is implemented")
	}
	cfg := &xhttp.Config{
		Host:    option.Host,
		Path:    option.Path,
		Mode:    option.Mode,
		Headers: option.Headers,
	}
	if cfg.Host == "" {
		cfg.Host = tlsConfig.Host
	}
	if option.ObfsKey != "" {
		// The vendor spells Xray's padding key as obfs_key.
		cfg.XPaddingKey = option.ObfsKey
		cfg.XPaddingObfsMode = true
	}

	makeTransport := func() http.RoundTripper {
		return xhttp.NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr)
			},
			func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) {
				opts := *tlsConfig
				if isH2 {
					opts.NextProtos = []string{"h2"}
				}
				return vmess.StreamTLSConn(ctx, conn, &opts)
			},
			nil,
			tlsConfig.NextProtos,
			0,
		)
	}

	var makeDownloadTransport xhttp.TransportMaker
	if option.Download != nil {
		download := option.Download
		server := tlsConfig.Host
		if download.Server != nil {
			server = *download.Server
		}
		port := 443
		if download.Port != nil {
			port = *download.Port
		}
		downloadAddr := net.JoinHostPort(server, strconv.Itoa(port))
		downloadTLS := true
		if download.TLS != nil {
			downloadTLS = *download.TLS
		}
		downloadSNI := server
		if download.ServerName != nil {
			downloadSNI = *download.ServerName
		}
		downloadPath := option.Path
		if download.Path != nil {
			downloadPath = *download.Path
		}
		downloadHost := downloadSNI
		if download.Host != nil {
			downloadHost = *download.Host
		}
		downloadSkipVerify := tlsConfig.SkipCertVerify
		if download.SkipCertVerify != nil {
			downloadSkipVerify = *download.SkipCertVerify
		}
		downloadFingerprint := tlsConfig.ClientFingerprint
		if download.ClientFingerprint != nil {
			downloadFingerprint = *download.ClientFingerprint
		}

		downloadCfg := *cfg
		downloadCfg.Host = downloadHost
		downloadCfg.Path = downloadPath
		cfg.DownloadConfig = &downloadCfg

		makeDownloadTransport = func() http.RoundTripper {
			return xhttp.NewTransport(
				func(ctx context.Context) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp", downloadAddr)
				},
				func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) {
					if !downloadTLS {
						return conn, nil
					}
					opts := vmess.TLSConfig{
						Host:              downloadSNI,
						SkipCertVerify:    downloadSkipVerify,
						ClientFingerprint: downloadFingerprint,
					}
					if isH2 {
						opts.NextProtos = []string{"h2"}
					}
					return vmess.StreamTLSConn(ctx, conn, &opts)
				},
				nil,
				nil,
				0,
			)
		}
	}

	return xhttp.NewClient(cfg, makeTransport, makeDownloadTransport, false)
}

var _ = log.Infoln
