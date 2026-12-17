// Package chainclient dials the blockchain JSON-RPC endpoint without letting its API key
// reach error messages.
package chainclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

// Dial connects to the JSON-RPC endpoint at rawURL. For http(s) URLs the query string (where
// rpc.dimo.org takes its apiKey) is kept out of the URL the RPC client knows and added to each
// request by the transport instead. net/http wraps transport failures in a *url.Error that
// prints the request URL, and those errors end up in our logs; this way they print the URL
// without the key. Other schemes are dialed as given.
func Dial(ctx context.Context, rawURL string) (*ethclient.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		// Don't wrap err: a *url.Error would print rawURL.
		return nil, fmt.Errorf("invalid RPC URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery == "" {
		c, err := ethclient.DialContext(ctx, rawURL)
		if err != nil {
			return nil, fmt.Errorf("failed to dial RPC %s://%s: %w", u.Scheme, u.Host, err)
		}
		return c, nil
	}
	query := u.RawQuery
	u.RawQuery = ""
	httpClient := &http.Client{Transport: &queryTransport{
		base:     http.DefaultTransport,
		scheme:   u.Scheme,
		host:     u.Host,
		rawQuery: query,
	}}
	rc, err := rpc.DialOptions(ctx, u.String(), rpc.WithHTTPClient(httpClient))
	if err != nil {
		return nil, fmt.Errorf("failed to dial RPC %s://%s: %w", u.Scheme, u.Host, err)
	}
	return ethclient.NewClient(rc), nil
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
