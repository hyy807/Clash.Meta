package outbound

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
