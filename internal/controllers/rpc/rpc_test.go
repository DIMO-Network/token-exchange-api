package rpc_test

import (
	"context"
	"testing"

	"github.com/DIMO-Network/token-exchange-api/internal/controllers/rpc"
	"github.com/DIMO-Network/token-exchange-api/pkg/grpc"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccessCheckRefusesOtherChains(t *testing.T) {
	// The access service isn't reached: a DID on another chain is refused first.
	srv := rpc.NewTokenExchangeServer(nil, 137)
	_, err := srv.AccessCheck(context.Background(), &grpc.AccessCheckRequest{
		Asset:      "did:erc721:1:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:123",
		Grantee:    "0x69F5C4D08F6bC8cD29fE5f004d46FB566270868d",
		Privileges: []string{"privilege:GetNonLocationHistory"},
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
