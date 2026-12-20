package signercheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rpc"
	"golang.org/x/sync/singleflight"
)

// ChainTTL is how long an answer is reused. Removing a console team member must end their access
// within about ten minutes, the lifetime of a vehicle JWT; this keeps the check's share of
// that to one minute.
const ChainTTL = 60 * time.Second

// ChainAttemptTimeout bounds each isSigner attempt. A stalled attempt (a request that the RPC
// endpoint, rpc.dimo.org, normally answers in well under 300 ms, lost on its way) is retried
// once on a new connection, so a cold check takes at most ChainAttempts*ChainAttemptTimeout
// (2.5 s), inside MaxCheckTime.
const ChainAttemptTimeout = 1250 * time.Millisecond

// MaxCheckTime bounds a cold check: ChainAttempts isSigner attempts.
const MaxCheckTime = 5 * time.Second

// ChainAttempts is how many times isSigner is tried when an attempt fails with a transport
// error (timeout, reset connection, 5xx or 429 from the endpoint).
const ChainAttempts = 2

// revertedCode is the JSON-RPC error code nodes answer with when eth_call reverts.
const revertedCode = 3

// maxEntries bounds the cache. When a write finds it full, expired answers are dropped, and if
// none are expired the cache starts over.
var maxEntries = 10_000

const isSignerABI = `[{"inputs":[{"internalType":"address","name":"signer","type":"address"}],"name":"isSigner","outputs":[{"internalType":"bool","name":"","type":"bool"}],"stateMutability":"view","type":"function"}]`

// licenseAccountABI is the part of DimoDeveloperLicenseAccount the checker calls.
var licenseAccountABI = func() abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(isSignerABI))
	if err != nil {
		panic(err)
	}
	return parsed
}()

// ChainChecker answers whether a signer may still act for a license by calling isSigner on
// the license account (the token's ethereum_address). An address with no contract code, or a
// contract that reverts the call, isn't a license: NotLicense. It reuses every answer for
// ChainTTL, never caches errors, and lets concurrent misses for the same key share one call.
type ChainChecker struct {
	caller bind.ContractCaller
	ttl    time.Duration
	// chainAttempt bounds each isSigner attempt; see ChainAttemptTimeout.
	chainAttempt time.Duration
	now          func() time.Time

	group singleflight.Group

	mu      sync.Mutex
	results map[signerKey]resultEntry
}

type signerKey struct {
	license common.Address
	signer  common.Address
}

type resultEntry struct {
	result  Result
	expires time.Time
}

// NewChainChecker returns a ChainChecker that calls isSigner through caller.
func NewChainChecker(caller bind.ContractCaller) *ChainChecker {
	return &ChainChecker{
		caller:       caller,
		ttl:          ChainTTL,
		chainAttempt: ChainAttemptTimeout,
		now:          time.Now,
		results:      make(map[signerKey]resultEntry),
	}
}

// Check implements Checker: Allowed or Denied from isSigner on the license account, or
// NotLicense when license isn't a license account.
func (c *ChainChecker) Check(ctx context.Context, license, signer common.Address) (Result, error) {
	key := signerKey{license: license, signer: signer}
	if result, ok := c.cachedResult(key); ok {
		return result, nil
	}
	v, err, _ := c.group.Do(license.Hex()+":"+signer.Hex(), func() (any, error) {
		if result, ok := c.cachedResult(key); ok {
			return result, nil
		}
		result, err := c.isSigner(ctx, license, signer)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.results) >= maxEntries {
			c.results = prune(c.results, c.now(), func(e resultEntry) time.Time { return e.expires })
		}
		c.results[key] = resultEntry{result: result, expires: c.now().Add(c.ttl)}
		return result, nil
	})
	if err != nil {
		return Denied, err
	}
	return v.(Result), nil
}

func (c *ChainChecker) cachedResult(key signerKey) (Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.results[key]
	if !ok || !c.now().Before(entry.expires) {
		return 0, false
	}
	return entry.result, true
}

// isSigner calls isSigner on the license account, detached from the request's cancellation
// (a shared call must not fail because its first caller went away). Each attempt is bounded
// by c.chainAttempt, and an attempt that fails with a transport error is retried, up to
// ChainAttempts in all: isSigner is a read, so repeating it is safe.
func (c *ChainChecker) isSigner(ctx context.Context, license, signer common.Address) (Result, error) {
	account := bind.NewBoundContract(license, licenseAccountABI, c.caller, nil, nil)
	for attempt := 1; ; attempt++ {
		callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.chainAttempt)
		var out []any
		err := account.Call(&bind.CallOpts{Context: callCtx}, &out, "isSigner", signer)
		cancel()
		if err == nil {
			isSigner, ok := out[0].(bool)
			if !ok {
				return Denied, fmt.Errorf("unexpected isSigner answer %T from %s", out[0], license.Hex())
			}
			if isSigner {
				return Allowed, nil
			}
			return Denied, nil
		}
		if notLicense(err) {
			return NotLicense, nil
		}
		if attempt >= ChainAttempts || !retryable(err) {
			return Denied, fmt.Errorf("failed to call isSigner on %s (attempt %d): %w", license.Hex(), attempt, err)
		}
	}
}

// notLicense reports whether a failed isSigner call means the address isn't a license
// account: it has no contract code, or its contract reverted the call.
func notLicense(err error) bool {
	if errors.Is(err, bind.ErrNoCode) {
		return true
	}
	var rpcErr rpc.Error
	return errors.As(err, &rpcErr) && rpcErr.ErrorCode() == revertedCode
}

// retryable reports whether a failed chain call may succeed if tried again: the request timed
// out or its connection broke, or the endpoint answered 5xx or 429. A JSON-RPC error (a revert)
// or a bad answer would fail the same way again.
func retryable(err error) bool {
	var httpErr rpc.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode >= 500 || httpErr.StatusCode == 429
	}
	var rpcErr rpc.Error
	if errors.As(err, &rpcErr) {
		return false
	}
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.As(err, &netErr)
}

// prune drops expired entries; if none were expired it starts over, so a cache never grows
// past maxEntries.
func prune[K comparable, V any](m map[K]V, now time.Time, expires func(V) time.Time) map[K]V {
	for k, v := range m {
		if !now.Before(expires(v)) {
			delete(m, k)
		}
	}
	if len(m) >= maxEntries {
		return make(map[K]V)
	}
	return m
}
