package services

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func TestIPFSClientFetchBoundsBody(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		size    int
		wantErr error
	}{
		{name: "at the limit", status: http.StatusOK, size: maxIPFSDocumentBytes},
		{name: "over the limit", status: http.StatusOK, size: maxIPFSDocumentBytes + 1, wantErr: errIPFSDocumentTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newTestIPFSClient(t, tt.status, tt.size)
			body, err := client.Fetch(t.Context(), "ipfs://doc")
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Len(t, body, tt.size)
		})
	}
}

func TestIPFSClientFetchTruncatesErrorBody(t *testing.T) {
	client := newTestIPFSClient(t, http.StatusBadGateway, maxIPFSDocumentBytes)
	_, err := client.Fetch(t.Context(), "ipfs://doc")
	require.ErrorContains(t, err, "502")
	require.Less(t, len(err.Error()), 2*maxIPFSErrorBodyBytes)
}

func newTestIPFSClient(t *testing.T, status, size int) *IPFSClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(bytes.Repeat([]byte("a"), size))
	}))
	t.Cleanup(srv.Close)
	logger := zerolog.Nop()
	client, err := NewIPFSClient(&logger, srv.URL, "5s")
	require.NoError(t, err)
	return client
}
