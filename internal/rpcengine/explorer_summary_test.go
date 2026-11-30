package rpcengine

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"privacy-proxy/internal/explorerdata"
	"privacy-proxy/internal/explorerprivacy"
	"privacy-proxy/internal/explorerquery"
	wire "privacy-proxy/internal/explorerv2data"
	"privacy-proxy/internal/historyfacts"
	"privacy-proxy/internal/readprivacyabi"
)

func TestObservedExplorerStatsCountOnlyEmittedProjection(t *testing.T) {
	zero := "0x" + strings.Repeat("0", 40)
	visible := "0x" + strings.Repeat("1", 40)
	items := []any{wire.Transaction{BlockNumber: qptr(1), From: zero, To: &zero}, wire.Transaction{BlockNumber: qptr(1), From: visible, To: &visible}, wire.Transaction{BlockNumber: qptr(2), From: visible}}
	stats, err := observedExplorerStats(items, wire.PageInfo{Coverage: wire.ObservedVisiblePage})
	if err != nil || stats.ObservedTransactions != "3" || stats.ObservedBlocks != "2" || stats.ObservedParticipantAddresses != "1" || stats.TotalTransactions != nil || stats.TotalAddresses != nil {
		t.Fatal(stats, err)
	}
	empty, err := observedExplorerStats(nil, wire.PageInfo{Coverage: wire.ObservedVisiblePage})
	if err != nil || empty.ObservedTransactions != "0" || empty.ObservedBlocks != "0" || empty.ObservedParticipantAddresses != "0" {
		t.Fatal(empty, err)
	}
}

func TestObservedExplorerUTCBucketsAndNoInventedEmptyIntervals(t *testing.T) {
	for _, test := range []struct {
		interval string
		times    []uint64
		want     string
	}{
		{"hour", []uint64{3599, 3600, 3601}, `[{"timestamp":"0","count":"1"},{"timestamp":"3600","count":"2"}]`},
		{"day", []uint64{86399, 86400, 4 * 86400}, `[{"timestamp":"0","count":"1"},{"timestamp":"86400","count":"1"},{"timestamp":"345600","count":"1"}]`},
		{"week", []uint64{345599, 345600, 950399, 950400}, `[{"timestamp":"0","count":"1"},{"timestamp":"345600","count":"2"},{"timestamp":"950400","count":"1"}]`},
	} {
		t.Run(test.interval, func(t *testing.T) {
			items := []any{}
			for _, stamp := range test.times {
				items = append(items, wire.Transaction{BlockTimestamp: qptr(stamp)})
			}
			points, err := observedExplorerHistory(items, test.interval)
			raw, _ := json.Marshal(points)
			if err != nil || string(raw) != test.want {
				t.Fatal(string(raw), err)
			}
		})
	}
	points, err := observedExplorerHistory(nil, "day")
	raw, _ := json.Marshal(points)
	if err != nil || string(raw) != "[]" {
		t.Fatal(string(raw), err)
	}
	if _, err := observedExplorerHistory([]any{wire.Transaction{BlockTimestamp: qptr(math.MaxUint64)}}, "week"); err != nil {
		t.Fatal("uint64 overflow", err)
	}
	for _, label := range []string{"stats", "stats/tx-history"} {
		request, err := parseExplorerRequest("/api/v2/explorer/"+label, "limit=1&cursor=opaque")
		if err != nil || request.limit != 1 || request.cursor != "opaque" {
			t.Fatal(label, request, err)
		}
		if _, err := parseExplorerRequest("/api/v2/explorer/"+label, "category=coin_transfer"); err == nil {
			t.Fatal("unsupported stats filter", label)
		}
	}
}

func TestExplorerPageDoesNotExposeRawContinuation(t *testing.T) {
	rawPosition := &explorerquery.Position{}
	views := []explorerquery.Data{
		{Exhausted: true},
		{Next: rawPosition},
	}
	var exhaustedBody string
	for _, data := range views {
		result := &ExplorerOperationResult{request: explorerRequest{collection: true, limit: 1}}
		x := &explorerRender{result: result}
		body, err := x.render(data, 0)
		if err != nil {
			t.Fatal(err)
		}
		if result.scanExhausted != data.Exhausted || (result.scanPosition != nil) != (data.Next != nil) {
			t.Fatal("private scan state was lost")
		}
		if data.Exhausted {
			exhaustedBody = string(body)
		} else if string(body) != exhaustedBody {
			t.Fatal("the public response changed with raw continuation", string(body))
		}
	}
}

func TestTransferVisibilityDoesNotGrantParentWithoutEventAccess(t *testing.T) {
	from := "0x" + strings.Repeat("1", 40)
	to := "0x" + strings.Repeat("2", 40)
	transfer := explorerdata.TokenTransfer{From: from, To: to}
	key := explorerprivacy.TransferLogKey(transfer.TxHash, transfer.LogIndex)
	x := &explorerRender{
		own: map[string]bool{},
		detailed: map[string]explorerdata.AddressVisibility{
			from: {Level: explorerdata.VisibilityFull},
			to:   {Level: explorerdata.VisibilityFull},
		},
		logs: map[string]explorerMatchedLog{key: {}},
	}
	if x.transferKeepsParent(transfer) {
		t.Fatal("visible addresses were treated as a token event grant")
	}
	x.logs[key] = explorerMatchedLog{emitter: historyRenderEmitter{metadata: historyfacts.Emitter{
		HasGrant: true,
		Rules:    &readprivacyabi.EventRulesField{Wildcard: true},
	}}}
	if !x.transferKeepsParent(transfer) {
		t.Fatal("visible transfer with event access lost its parent")
	}
	x.detailed[to] = explorerdata.AddressVisibility{}
	if x.transferKeepsParent(transfer) {
		t.Fatal("a single visible counterparty was treated as sufficient")
	}
	x.own[from] = true
	delete(x.logs, key)
	if !x.transferKeepsParent(transfer) {
		t.Fatal("own-wallet transfer lost its parent")
	}
}
