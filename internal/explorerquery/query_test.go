package explorerquery

import (
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeTransferKindClosedAndFamilyBound(t *testing.T) {
	for _, kind := range []TokenKind{"", TokenKindERC20, TokenKindERC721, TokenKindERC1155} {
		if _, e := Normalize(Query{Family: Transfers, RawLimit: 1, TokenKind: kind}); e != nil {
			t.Fatal(kind, e)
		}
	}
	for _, q := range []Query{{Family: Transfers, RawLimit: 1, TokenKind: "erc20"}, {Family: Transfers, RawLimit: 1, TokenKind: "ERC777"}, {Family: Transactions, RawLimit: 1, TokenKind: TokenKindERC20}} {
		if _, e := Normalize(q); e == nil {
			t.Fatal("invalid kind accepted", q)
		}
	}
}

func TestNormalizeCandidatesAreBoundAndExclusive(t *testing.T) {
	a := "0x" + strings.Repeat("1", 40)
	b := "0x" + strings.Repeat("2", 40)
	share := "0x" + strings.Repeat("a", 64)
	ok := Query{Family: Transactions, RawLimit: 100, Candidates: &Candidates{Parties: []string{a, b}, Destinations: []string{b}, Transfers: []TransferCandidates{{AnyParty: []string{a}}, {Tokens: []string{b}, From: []string{a, b}, To: []string{a, b}}}, Shares: []string{share}, Rows: 82}}
	n, e := Normalize(ok)
	if e != nil || n.Candidates == nil || &n.Candidates.Parties[0] == &ok.Candidates.Parties[0] || &n.Candidates.Transfers[1].From[0] == &ok.Candidates.Transfers[1].From[0] {
		t.Fatal("valid candidates rejected or aliased", e)
	}
	many := make([]string, 4097)
	for i := range many {
		many[i] = "0x" + strings.Repeat("0", 32) + fmt.Sprintf("%08x", i+1)
	}
	c := func(f func(*Candidates)) Query {
		v := Candidates{Parties: []string{a}, Rows: 1}
		f(&v)
		return Query{Family: Transactions, RawLimit: 100, Candidates: &v}
	}
	for name, q := range map[string]Query{
		"unsorted":            c(func(v *Candidates) { v.Parties = []string{b, a} }),
		"duplicate":           c(func(v *Candidates) { v.Destinations = []string{a, a} }),
		"uppercase":           c(func(v *Candidates) { v.Parties = []string{strings.ToUpper(a)} }),
		"too many":            c(func(v *Candidates) { v.Parties = many }),
		"rows zero":           c(func(v *Candidates) { v.Rows = 0 }),
		"rows over raw":       c(func(v *Candidates) { v.Rows = 102 }),
		"bad share":           c(func(v *Candidates) { v.Shares = []string{"0x01"} }),
		"unbounded transfers": c(func(v *Candidates) { v.Transfers = []TransferCandidates{{Tokens: []string{a}}} }),
		"unsorted transfer":   c(func(v *Candidates) { v.Transfers = []TransferCandidates{{From: []string{b, a}}} }),
		"too many streams":    c(func(v *Candidates) { v.Transfers = make([]TransferCandidates, 5) }),
		"not tx family":       {Family: Transfers, RawLimit: 100, Candidates: &Candidates{Parties: []string{a}, Rows: 1}},
		"with address":        {Family: Transactions, RawLimit: 100, Address: a, Candidates: &Candidates{Parties: []string{a}, Rows: 1}},
		"with hash":           {Family: Transactions, RawLimit: 100, Hash: share, Candidates: &Candidates{Parties: []string{a}, Rows: 1}},
	} {
		if _, e := Normalize(q); e == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, e := Normalize(Query{Family: Transactions, RawLimit: 100, Candidates: &Candidates{Rows: 1}}); e != nil {
		t.Fatal("empty candidate set (sees nothing) rejected", e)
	}
}
