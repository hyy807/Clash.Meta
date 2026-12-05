//go:build !ios && !android

package outbound

import "github.com/metacubex/http"

// acquireXHTTPTransport on desktop builds gives every proxy its own transport.
// The shared-transport cache exists for the iOS/Android memory budget only;
// sharing one HTTP/2 connection across a whole subscription makes delay
// samples intermittently time out when that connection stalls or the server
// resets it, which on desktop buys nothing and costs reliability.
func acquireXHTTPTransport(_ xhttpTransportKey, makeTransport func() http.RoundTripper) (http.RoundTripper, func()) {
	return makeTransport(), func() {}
}
