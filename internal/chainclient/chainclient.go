// Package chainclient dials the blockchain JSON-RPC endpoint without letting its API key
// reach error messages.
package chainclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

// IdleConnTimeout closes pooled connections idle this long, well before the AWS NAT gateway
// (350 s) or Cloudflare forget them, so a request never goes out on a connection that is
// already dead.
const IdleConnTimeout = 90 * time.Second

// Dial connects to the JSON-RPC endpoint at rawURL.
//
// For http(s) URLs it uses its own transport, HTTP/1.1 only: over HTTP/2 every request shares
// one connection, so when that connection stalls, all calls in flight time out together and a
// retry goes out on the same stalled connection. Over HTTP/1.1 a request that times out closes
// its own connection and the retry (see signercheck.ChainChecker) gets another one.
//
// The query string (where rpc.dimo.org takes its apiKey) is kept out of the URL the RPC client
// knows and added to each request by the transport instead. net/http wraps transport failures
// in a *url.Error that prints the request URL, and those errors end up in our logs; this way
// they print the URL without the key. Other schemes are dialed as given.
func Dial(ctx context.Context, rawURL string) (*ethclient.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		// Don't wrap err: a *url.Error would print rawURL.
		return nil, fmt.Errorf("invalid RPC URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		c, err := ethclient.DialContext(ctx, rawURL)
		if err != nil {
			return nil, fmt.Errorf("failed to dial RPC %s://%s: %w", u.Scheme, u.Host, err)
		}
		return c, nil
	}
	var transport http.RoundTripper = newTransport()
	if u.RawQuery != "" {
		transport = &queryTransport{
			base:     transport,
			scheme:   u.Scheme,
			host:     u.Host,
			rawQuery: u.RawQuery,
		}
		u.RawQuery = ""
	}
	httpClient := &http.Client{Transport: transport}
	rc, err := rpc.DialOptions(ctx, u.String(), rpc.WithHTTPClient(httpClient))
	if err != nil {
		return nil, fmt.Errorf("failed to dial RPC %s://%s: %w", u.Scheme, u.Host, err)
	}
	return ethclient.NewClient(rc), nil
}

// newTransport returns the default transport limited to HTTP/1.1 (in the TLS handshake too), with IdleConnTimeout and
// room for a few idle connections per host.
func newTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	// Protocols alone isn't enough: the clone keeps ForceAttemptHTTP2, so TLS still offers
	// "h2" in ALPN, a server like Cloudflare picks it, and the HTTP/1.1 transport then
	// reads HTTP/2 frames ("malformed HTTP response"). Offer only http/1.1 in the handshake.
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	t.IdleConnTimeout = IdleConnTimeout
	t.MaxIdleConnsPerHost = 16
	return t
}

// queryTransport sets rawQuery on outgoing requests to the configured scheme and host only,
// so a redirect to another host never receives the key. It works on a clone, so the request
// net/http reports in errors keeps the query-less URL.
type queryTransport struct {
	base     http.RoundTripper
	scheme   string
	host     string
	rawQuery string
}

func (t *queryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != t.scheme || req.URL.Host != t.host {
		return t.base.RoundTrip(req)
	}
	r := req.Clone(req.Context())
	r.URL.RawQuery = t.rawQuery
	return t.base.RoundTrip(r)
}
