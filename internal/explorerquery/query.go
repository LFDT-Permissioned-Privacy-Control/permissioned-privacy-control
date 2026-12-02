package explorerquery

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"privacy-proxy/internal/admissionsharedata"
)

var (
	ErrInvalid     = errors.New("invalid indexed read")
	ErrUnavailable = errors.New("indexed source unavailable")
	ErrTooBroad    = errors.New("indexed read exceeds limit")
	ErrConflict    = errors.New("indexed read changed")
	ErrPruned      = errors.New("indexed history pruned")
	ErrNotFound    = errors.New("indexed object not found")
)

type Family string

const (
	Blocks       Family = "blocks"
	Transactions Family = "transactions"
	Transfers    Family = "transfers"
	Internals    Family = "internals"
	Logs         Family = "logs"
	Tokens       Family = "tokens"
	Balances     Family = "balances"
	Holders      Family = "holders"
	Contracts    Family = "contracts"
	Addresses    Family = "addresses"
	Sync         Family = "sync"
	Progress     Family = "progress"
	Search       Family = "search"
)

type Anchor struct {
	Number uint64
	Hash   string
}
type Position struct {
	Block                uint64
	Index                uint32
	Hash, Subkey, Amount string
}
type Query struct {
	Family                               Family
	Address, Hash, Token, Topic0, Search string
	AddressSet                           []string `json:",omitempty"`
	TokenSet                             []string `json:",omitempty"`
	Block, From, Through                 *uint64
	Upper                                *Anchor
	After                                *Position
	DatasetEpoch                         string
	RunFloor                             *uint64
	RawLimit                             int
	TokenKind                            TokenKind                `json:"tokenKind,omitempty"`
	Candidates                           *Candidates              `json:",omitempty"`
	Fence                                admissionsharedata.Fence `json:"-"`
	Budget                               *ReadBudget              `json:"-"`
}

// Candidates narrows a network-wide transaction list to the rows the viewer
// will see, before the page limit. OPS derives it from the viewer's current
// rights; it never comes from the request. Every returned row still passes the
// ordinary row policy. Each field is an indexer stream; the union is listed:
//   - Parties: transactions with one of these as sender, recipient or
//     created contract;
//   - Destinations: transactions sent to one of these;
//   - Transfers: transactions with a token transfer matching one filter;
//   - Shares: transactions shared with the viewer.
//
// Empty streams mean the viewer sees no row. Rows bounds the candidate rows
// returned for one page.
type Candidates struct {
	Parties      []string             `json:",omitempty"`
	Destinations []string             `json:",omitempty"`
	Transfers    []TransferCandidates `json:",omitempty"`
	Shares       []string             `json:",omitempty"`
	Rows         int
}

// TransferCandidates selects token transfers. Set fields are ANDed; at least
// one of AnyParty, From or To is set, so a stream is never unbounded.
type TransferCandidates struct {
	AnyParty []string `json:",omitempty"`
	From     []string `json:",omitempty"`
	To       []string `json:",omitempty"`
	Tokens   []string `json:",omitempty"`
}

const (
	MaxCandidateAddresses = 4096
	MaxCandidateShares    = 4096
	maxCandidateTransfers = 4
)

type TokenKind string

const (
	TokenKindERC20   TokenKind = "ERC20"
	TokenKindERC721  TokenKind = "ERC721"
	TokenKindERC1155 TokenKind = "ERC1155"
)

func (k TokenKind) Valid() bool {
	return k == TokenKindERC20 || k == TokenKindERC721 || k == TokenKindERC1155
}

var addressPattern = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
var hashPattern = regexp.MustCompile(`^0x[0-9a-f]{64}$`)

func ValidAddress(s string) bool { return addressPattern.MatchString(s) }
func ValidHash(s string) bool    { return hashPattern.MatchString(s) }
func Normalize(q Query) (Query, error) {
	for _, set := range [][]string{q.AddressSet, q.TokenSet} {
		if len(set) > 25 {
			return Query{}, ErrTooBroad
		}
		for i, a := range set {
			if !ValidAddress(a) || i > 0 && set[i-1] >= a {
				return Query{}, ErrInvalid
			}
		}
	}
	if len(q.AddressSet) > 0 && q.Address != "" || len(q.TokenSet) > 0 && q.Token != "" {
		return Query{}, ErrInvalid
	}
	q.AddressSet = append([]string(nil), q.AddressSet...)
	q.TokenSet = append([]string(nil), q.TokenSet...)
	switch q.Family {
	case Blocks, Transactions, Transfers, Internals, Logs, Tokens, Balances, Holders, Contracts, Addresses, Sync, Progress, Search:
	default:
		return Query{}, ErrInvalid
	}
	if q.TokenKind != "" && (q.Family != Transfers || !q.TokenKind.Valid()) {
		return Query{}, ErrInvalid
	}
	if q.Candidates != nil {
		c, err := normalizeCandidates(q)
		if err != nil {
			return Query{}, err
		}
		q.Candidates = c
	}
	if q.RawLimit < 1 || q.RawLimit > 1024 || q.Address != "" && !ValidAddress(q.Address) || q.Token != "" && !ValidAddress(q.Token) || q.Hash != "" && !ValidHash(q.Hash) || q.Topic0 != "" && !ValidHash(q.Topic0) || len(q.Search) > 128 {
		return Query{}, ErrInvalid
	}
	for _, n := range []*uint64{q.Block, q.From, q.Through} {
		if n != nil && *n > 1<<63-1 {
			return Query{}, ErrInvalid
		}
	}
	if q.From != nil && q.Through != nil && *q.From > *q.Through {
		return Query{}, ErrInvalid
	}
	if q.Upper != nil {
		if q.Upper.Number > 1<<63-1 || !ValidHash(q.Upper.Hash) {
			return Query{}, ErrInvalid
		}
		c := *q.Upper
		q.Upper = &c
	}
	if q.After != nil {
		c := *q.After
		if c.Block > 1<<63-1 || len(c.Hash) > 66 || len(c.Subkey) > 256 || len(c.Amount) > 78 {
			return Query{}, ErrInvalid
		}
		q.After = &c
	}
	for _, n := range []**uint64{&q.Block, &q.From, &q.Through, &q.RunFloor} {
		if *n != nil {
			v := **n
			*n = &v
		}
	}
	return q, nil
}

// A candidate read replaces the unfiltered network-wide scan only. It never
// combines with a caller-selected address, hash, block or text filter.
func normalizeCandidates(q Query) (*Candidates, error) {
	c := q.Candidates
	if q.Family != Transactions || q.Address != "" || len(q.AddressSet) > 0 || len(q.TokenSet) > 0 || q.Hash != "" || q.Block != nil || q.From != nil || q.Through != nil || q.Search != "" || q.Topic0 != "" || q.Token != "" {
		return nil, ErrInvalid
	}
	if c.Rows < 1 || c.Rows > 256 || c.Rows > q.RawLimit+1 || len(c.Transfers) > maxCandidateTransfers || len(c.Shares) > MaxCandidateShares {
		return nil, ErrInvalid
	}
	out := &Candidates{Rows: c.Rows}
	var ok bool
	if out.Parties, ok = candidateAddresses(c.Parties); !ok {
		return nil, ErrInvalid
	}
	if out.Destinations, ok = candidateAddresses(c.Destinations); !ok {
		return nil, ErrInvalid
	}
	for _, t := range c.Transfers {
		if len(t.AnyParty) == 0 && len(t.From) == 0 && len(t.To) == 0 {
			return nil, ErrInvalid
		}
		var n TransferCandidates
		for _, f := range []struct{ in, out *[]string }{{&t.AnyParty, &n.AnyParty}, {&t.From, &n.From}, {&t.To, &n.To}, {&t.Tokens, &n.Tokens}} {
			if *f.out, ok = candidateAddresses(*f.in); !ok {
				return nil, ErrInvalid
			}
		}
		out.Transfers = append(out.Transfers, n)
	}
	for i, h := range c.Shares {
		if !ValidHash(h) || i > 0 && c.Shares[i-1] >= h {
			return nil, ErrInvalid
		}
	}
	out.Shares = append([]string(nil), c.Shares...)
	return out, nil
}

func candidateAddresses(in []string) ([]string, bool) {
	if len(in) > MaxCandidateAddresses {
		return nil, false
	}
	for i, a := range in {
		if !ValidAddress(a) || i > 0 && in[i-1] >= a {
			return nil, false
		}
	}
	return append([]string(nil), in...), true
}

func (q Query) Digest() [32]byte { raw, _ := json.Marshal(q); return sha256.Sum256(raw) }
func (q Query) Bind(ctx context.Context) (context.Context, context.CancelFunc, error) {
	return q.Fence.Bind(ctx)
}
func (q Query) Deadline() time.Time { d, _ := q.Fence.Original(); return d }
