package signercheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"
)

// fakeCaller answers isSigner calls from a queue (the last answer repeats). With block set,
// each call waits for release to close or its context to end.
type fakeCaller struct {
	mu      sync.Mutex
	noCode  bool
	answers []fakeAnswer
	calls   []ethereum.CallMsg
	block   bool
	release chan struct{}
}

type fakeAnswer struct {
	isSigner bool
	err      error
}

func (f *fakeCaller) CodeAt(context.Context, common.Address, *big.Int) ([]byte, error) {
	if f.noCode {
		return nil, nil
	}
	return []byte{0x60}, nil
}

func (f *fakeCaller) CallContract(ctx context.Context, call ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	f.mu.Lock()
	answer := f.answers[min(len(f.calls), len(f.answers)-1)]
	f.calls = append(f.calls, call)
	f.mu.Unlock()
	if f.block {
		select {
		case <-f.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if answer.err != nil {
		return nil, answer.err
	}
	if f.noCode {
		return nil, nil // eth_call on an address without code answers 0x
	}
	out := make([]byte, 32)
	if answer.isSigner {
		out[31] = 1
	}
	return out, nil
}

func (f *fakeCaller) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

var (
	chainLicense = common.HexToAddress("0x299671D2b32ED62Cc61ce65D8f2b9e4f78486B37")
	chainSigner  = common.HexToAddress("0x71efD5d71a597eB6BEC28DFDB05a49283a3e20c5")
)

func newTestChecker(caller *fakeCaller, now *time.Time) *ChainChecker {
	checker := NewChainChecker(caller)
	checker.now = func() time.Time { return *now }
	return checker
}

func TestChainCheckerCallsIsSignerOnTheLicenseAccount(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &fakeCaller{answers: []fakeAnswer{{isSigner: true}}}

	got, err := newTestChecker(caller, &now).Check(context.Background(), chainLicense, chainSigner)

	require.NoError(t, err)
	require.Equal(t, Allowed, got)
	require.Len(t, caller.calls, 1)
	call := caller.calls[0]
	require.Equal(t, chainLicense, *call.To)
	require.Equal(t, crypto.Keccak256([]byte("isSigner(address)"))[:4], call.Data[:4])
	require.Equal(t, chainSigner, common.BytesToAddress(call.Data[4:36]))
}

func TestChainCheckerCachesBothAnswersForTTL(t *testing.T) {
	for _, isSigner := range []bool{true, false} {
		now := time.Unix(1_700_000_000, 0)
		caller := &fakeCaller{answers: []fakeAnswer{{isSigner: isSigner}, {isSigner: !isSigner}}}
		checker := newTestChecker(caller, &now)
		want := map[bool]Result{true: Allowed, false: Denied}

		got, err := checker.Check(context.Background(), chainLicense, chainSigner)
		require.NoError(t, err)
		require.Equal(t, want[isSigner], got)

		now = now.Add(ChainTTL - time.Second)
		got, err = checker.Check(context.Background(), chainLicense, chainSigner)
		require.NoError(t, err)
		require.Equal(t, want[isSigner], got, "an answer within the TTL comes from the cache")
		require.Equal(t, 1, caller.callCount())

		now = now.Add(time.Second)
		got, err = checker.Check(context.Background(), chainLicense, chainSigner)
		require.NoError(t, err)
		require.Equal(t, want[!isSigner], got, "at the TTL the chain is asked again")
		require.Equal(t, 2, caller.callCount())
	}
}

func TestChainCheckerNotLicense(t *testing.T) {
	for _, tc := range []struct {
		name   string
		caller *fakeCaller
	}{
		{"no contract code", &fakeCaller{noCode: true, answers: []fakeAnswer{{}}}},
		{"contract reverts", &fakeCaller{answers: []fakeAnswer{{err: rpcError{code: 3, msg: "execution reverted"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			checker := newTestChecker(tc.caller, &now)
			for range 2 {
				got, err := checker.Check(context.Background(), chainLicense, chainSigner)
				require.NoError(t, err)
				require.Equal(t, NotLicense, got)
			}
			require.Equal(t, 1, tc.caller.callCount(), "the not-a-license answer is cached too")
		})
	}
}

func TestChainCheckerDoesNotCacheErrors(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &fakeCaller{answers: []fakeAnswer{{err: errors.New("rpc down")}, {isSigner: true}}}
	checker := newTestChecker(caller, &now)

	_, err := checker.Check(context.Background(), chainLicense, chainSigner)
	require.ErrorContains(t, err, "rpc down")

	got, err := checker.Check(context.Background(), chainLicense, chainSigner)
	require.NoError(t, err)
	require.Equal(t, Allowed, got)
	require.Equal(t, 2, caller.callCount())
}

func TestChainCheckerKeysByLicenseAndSigner(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &fakeCaller{answers: []fakeAnswer{{isSigner: true}, {isSigner: false}}}
	checker := newTestChecker(caller, &now)
	other := common.HexToAddress("0x955029AC2539f4D57A1D7E6Ef2b97617e95Eb1D4")

	got, err := checker.Check(context.Background(), chainLicense, chainSigner)
	require.NoError(t, err)
	require.Equal(t, Allowed, got)

	got, err = checker.Check(context.Background(), chainLicense, other)
	require.NoError(t, err)
	require.Equal(t, Denied, got)
	require.Equal(t, 2, caller.callCount())
}

func TestChainCheckerBoundsTheCache(t *testing.T) {
	previous := maxEntries
	maxEntries = 2
	t.Cleanup(func() { maxEntries = previous })

	now := time.Unix(1_700_000_000, 0)
	checker := newTestChecker(&fakeCaller{answers: []fakeAnswer{{isSigner: true}}}, &now)

	for i := range 3 {
		_, err := checker.Check(context.Background(), chainLicense, common.BigToAddress(big.NewInt(int64(i+1))))
		require.NoError(t, err)
	}
	require.LessOrEqual(t, len(checker.results), 2)
}

func TestChainCheckerTimesOut(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &fakeCaller{answers: []fakeAnswer{{isSigner: true}}, block: true, release: make(chan struct{})}
	checker := newTestChecker(caller, &now)
	checker.chainAttempt = 50 * time.Millisecond

	start := time.Now()
	_, err := checker.Check(context.Background(), chainLicense, chainSigner)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 2*time.Second)
	require.Equal(t, ChainAttempts, caller.callCount(), "a timed-out attempt is retried")
}

// stallFirstCaller stalls its first call until the context ends and answers true after that.
type stallFirstCaller struct {
	fakeCaller
}

func (f *stallFirstCaller) CallContract(ctx context.Context, call ethereum.CallMsg, n *big.Int) ([]byte, error) {
	if f.callCount() == 0 {
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.fakeCaller.CallContract(ctx, call, n)
}

func TestChainCheckerRetriesAStalledCall(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &stallFirstCaller{fakeCaller{answers: []fakeAnswer{{isSigner: true}}}}
	checker := NewChainChecker(caller)
	checker.now = func() time.Time { return now }
	checker.chainAttempt = 50 * time.Millisecond

	got, err := checker.Check(context.Background(), chainLicense, chainSigner)

	require.NoError(t, err)
	require.Equal(t, Allowed, got)
	require.Equal(t, 2, caller.callCount())
}

func TestChainCheckerRetriesOnlyTransportErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"timeout", context.DeadlineExceeded, true},
		{"connection reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		{"eof", io.ErrUnexpectedEOF, true},
		{"http 503", rpc.HTTPError{StatusCode: 503, Status: "503 Service Unavailable"}, true},
		{"http 429", rpc.HTTPError{StatusCode: 429, Status: "429 Too Many Requests"}, true},
		{"http 401", rpc.HTTPError{StatusCode: 401, Status: "401 Unauthorized"}, false},
		{"other json-rpc error", rpcError{code: -32000, msg: "header not found"}, false},
		{"other", errors.New("abi: cannot unmarshal"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			caller := &fakeCaller{answers: []fakeAnswer{{err: fmt.Errorf("wrapped: %w", tc.err)}, {isSigner: true}}}
			got, err := newTestChecker(caller, &now).Check(context.Background(), chainLicense, chainSigner)
			if tc.retry {
				require.NoError(t, err)
				require.Equal(t, Allowed, got)
				require.Equal(t, 2, caller.callCount())
			} else {
				require.ErrorContains(t, err, tc.err.Error())
				require.Equal(t, 1, caller.callCount())
			}
		})
	}
}

type rpcError struct {
	code int
	msg  string
}

func (e rpcError) Error() string  { return e.msg }
func (e rpcError) ErrorCode() int { return e.code }

func TestChainCheckerWorstCaseFitsMaxCheckTime(t *testing.T) {
	// A cold check makes up to ChainAttempts chain calls.
	require.Less(t, ChainAttempts*ChainAttemptTimeout, MaxCheckTime)
}

func TestChainCheckerSharesConcurrentMisses(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	caller := &fakeCaller{answers: []fakeAnswer{{isSigner: true}}, block: true, release: make(chan struct{})}
	checker := newTestChecker(caller, &now)

	var wg sync.WaitGroup
	results := make([]Result, 10)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := checker.Check(context.Background(), chainLicense, chainSigner)
			if err != nil {
				t.Error(err) // not require: FailNow must not run off the test goroutine
			}
			results[i] = got
		}()
	}
	require.Eventually(t, func() bool { return caller.callCount() == 1 }, time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond) // let the other goroutines join the in-flight call
	close(caller.release)
	wg.Wait()

	require.Equal(t, 1, caller.callCount())
	for _, got := range results {
		require.Equal(t, Allowed, got)
	}
}
