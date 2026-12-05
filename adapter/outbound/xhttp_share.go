package outbound

import (
	"sync"
	"sync/atomic"

	"github.com/metacubex/http"
)

// xhttpTransportKey identifies proxies that can safely share one HTTP
// transport. A subscription with 120 regions usually points every node at the
// same server with the same SNI / fingerprint / REALITY key — only the request
// path differs — yet each node built its own transport, pinning TLS state, a
// connection pool and buffers. On device that measured ~280KB of resident
// memory per node, which is what pushed the iOS Network Extension over its
// jetsam budget after a delay sweep.
type xhttpTransportKey struct {
	addr          string
	serverName    string
	clientFP      string
	fp            string
	realityPubKey string
	realityShort  string
	mode          string
	tls           bool
	skipVerify    bool
	nameVerify    string
	tfo           bool
	mptcp         bool
}

type xhttpSharedTransport struct {
	key  xhttpTransportKey
	rt   http.RoundTripper
	refs atomic.Int32
}

var xhttpTransports sync.Map // xhttpTransportKey -> *xhttpSharedTransport

// acquireXHTTPTransport returns a transport shared by every proxy with the same
// key, plus a release func that closes it once the last proxy lets go.
func acquireXHTTPTransport(key xhttpTransportKey, makeTransport func() http.RoundTripper) (http.RoundTripper, func()) {
	if v, ok := xhttpTransports.Load(key); ok {
		st := v.(*xhttpSharedTransport)
		st.refs.Add(1)
		return st.rt, st.release
	}
	st := &xhttpSharedTransport{key: key, rt: makeTransport()}
	st.refs.Store(1)
	actual, loaded := xhttpTransports.LoadOrStore(key, st)
	if loaded {
		shared := actual.(*xhttpSharedTransport)
		shared.refs.Add(1)
		return shared.rt, shared.release
	}
	return st.rt, st.release
}

func (st *xhttpSharedTransport) release() {
	if st.refs.Add(-1) > 0 {
		return
	}
	xhttpTransports.Delete(st.key)
	if closer, ok := st.rt.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
