package walletops_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	f "privacy-proxy/internal/brokertest"
	"privacy-proxy/internal/identity"
	"privacy-proxy/internal/walletops"
)

const testNow = int64(1800000000)

type countingStore struct{ calls int }

func (s *countingStore) WithActorTransaction(context.Context, walletops.Namespace, walletops.ExpectedState, string, func(walletops.ActorTx) error) error {
	s.calls++
	return walletops.ErrUnavailable
}
func (s *countingStore) LoadActive(context.Context, walletops.Namespace, walletops.ExpectedState, string, int) ([]walletops.OwnershipFact, error) {
	s.calls++
	return nil, nil
}
func (s *countingStore) ResolveActiveActors(context.Context, walletops.Namespace, walletops.ExpectedState, common.Address, int) ([]string, error) {
	return nil, nil
}

// Wallet ownership is account state: the Explorer read token may list the
// user's own wallets but cannot link, unlink or refresh one, even if a
// request reached the service directly.
func TestExplorerTokenListsButNeverChangesWallets(t *testing.T) {
	core := f.Snapshot(t, nil)
	store := &countingStore{}
	service, err := walletops.New(walletops.Config{Snapshot: core, Clock: func() time.Time { return time.Unix(testNow, 0) }, Binding: walletops.ServiceBinding{ServiceOrigin: "https://ops.test", Environment: core.Metadata().Environment, ChainID: core.Metadata().ChainID, GenesisHash: "0x" + strings.Repeat("ab", 32), DeploymentID: "explorer-token"}, State: walletops.ExpectedState{Generation: "88888888-8888-4888-8888-888888888888"}, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	explorer := f.HumanAccess(t, core, identity.ExplorerAudience("core"), testNow, "Reader")
	if response, err := service.Own(t.Context(), explorer); err != nil || response == nil || store.calls != 1 {
		t.Fatal("Explorer token could not list own wallets", err)
	}
	address := "0x" + strings.Repeat("1", 40)
	for name, call := range map[string]func() (*walletops.Response, error){
		"challenge": func() (*walletops.Response, error) {
			return service.Issue(t.Context(), explorer, walletops.ChallengeRequest{Address: address})
		},
		"verify": func() (*walletops.Response, error) {
			return service.Verify(t.Context(), explorer, walletops.VerifyRequest{Nonce: strings.Repeat("0", 64), Address: address, Signature: "0x" + strings.Repeat("0", 130)})
		},
		"unlink":      func() (*walletops.Response, error) { return service.Unlink(t.Context(), explorer, address) },
		"refresh ENS": func() (*walletops.Response, error) { return service.RefreshENS(t.Context(), explorer, address) },
	} {
		t.Run(name, func(t *testing.T) {
			before := store.calls
			if response, err := call(); !errors.Is(err, walletops.ErrUnauthorized) || response != nil || store.calls != before {
				t.Fatal("Explorer token reached a wallet change", err)
			}
		})
	}
	if _, err := service.Unlink(t.Context(), f.HumanAccess(t, core, "core", testNow, "Reader"), address); errors.Is(err, walletops.ErrUnauthorized) {
		t.Fatal("Core token refused for unlink")
	}
}
