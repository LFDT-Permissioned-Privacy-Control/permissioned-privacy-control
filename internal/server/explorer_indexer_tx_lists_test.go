package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	indexerv1 "privacy-proxy/gen/go/chain_indexer/v1"
	"privacy-proxy/internal/explorer"
	"privacy-proxy/internal/explorer/indexerclient"
	"privacy-proxy/internal/rbac"
)

// The explorer's transaction lists (/transactions/:hash/logs, /transfers,
// /internal) read through the ops-indexer gRPC client. ops-indexer #93 pages
// those lists (25 rows when no page is sent, at most 100 per page) and answers
// a read below its retention floor with OutOfRange / HISTORY_PRUNED. These
// tests run the production handlers, redactor and RBAC database against a fake
// indexer that serves one transaction with 130 rows of each kind.

type txListIndexerMode int

const (
	txListPaged          txListIndexerMode = iota // after #93: pages, opaque cursor
	txListUnpaged                                 // before #93: every row, no cursor
	txListPrunedTx                                // the transaction's block is below the retention floor
	txListPrunedRetained                          // history is pruned, the transaction is retained
)

// fakeTxListIndexer serves rpTx1 of the read-profile fixture. Row i of each
// list repeats the fixture's pattern rpLogs()[i%3] at log index (or trace
// address) i, so the fixture's admitted sets scale to i%3. Each response
// carries total_count, the transaction's row count, as the indexer does.
//
// It also serves the fixture's block with n transactions (rpBlockTx(i), sent
// by the participant E for even i and by the third party Q for odd i, both
// to the org contract C) and n internal transactions (one C -> P frame under
// each of them). The modes apply to the block as an explicit target: pruned
// means the block is below the floor, and a retained block has no terminal
// cursor.
type fakeTxListIndexer struct {
	indexerv1.UnimplementedIndexerServiceServer

	mu    sync.Mutex
	mode  txListIndexerMode
	n     int
	block uint64
	pages []*indexerv1.PageRequest
}

func (f *fakeTxListIndexer) set(mode txListIndexerMode, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode, f.n, f.pages = mode, n, nil
}

func (f *fakeTxListIndexer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func (f *fakeTxListIndexer) requests() []*indexerv1.PageRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*indexerv1.PageRequest(nil), f.pages...)
}

func txListPruned(floor uint64) error {
	st, err := status.New(codes.OutOfRange, "history pruned before block "+strconv.FormatUint(floor, 10)).
		WithDetails(&errdetails.ErrorInfo{Reason: "HISTORY_PRUNED", Domain: "indexer.ops", Metadata: map[string]string{"history_from_block": strconv.FormatUint(floor, 10)}})
	if err != nil {
		panic(err)
	}
	return st.Err()
}

// window applies the indexer's paging and retention rules to one request.
func (f *fakeTxListIndexer) window(hash string, page *indexerv1.PageRequest) (int, int, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages = append(f.pages, page)
	if !strings.EqualFold(hash, rpTx1) {
		return 0, 0, "", nil
	}
	switch f.mode {
	case txListUnpaged:
		return 0, f.n, "", nil
	case txListPrunedTx:
		return 0, 0, "", txListPruned(f.block + 1)
	}
	cursor := page.GetCursor()
	if cursor == "terminal" {
		return 0, 0, "", txListPruned(f.block)
	}
	size := int(page.GetPageSize())
	if size == 0 {
		size = 25
	}
	size = min(size, 100)
	start := 0
	if cursor != "" {
		start, _ = strconv.Atoi(cursor)
	}
	end := min(start+size, f.n)
	next := ""
	if end < f.n {
		next = strconv.Itoa(end)
	} else if f.mode == txListPrunedRetained {
		next = "terminal"
	}
	return start, end, next, nil
}

// rpBlockTxTime is the timestamp of the fixture's block in the fake indexer.
const rpBlockTxTime = 1_700_000_000

func rpBlockTx(i int) string { return fmt.Sprintf("0x%064x", 0xb10c0000+i) }

func (f *fakeTxListIndexer) blockTx(i int) *indexerv1.Transaction {
	from := rpQ
	if i%2 == 0 {
		from = rpE
	}
	return &indexerv1.Transaction{
		Hash: rpBlockTx(i), BlockNumber: f.block, TransactionIndex: uint32(i), From: from, To: rpC, Input: "0x",
		Value: &indexerv1.BigInt{Value: "42"}, Status: indexerv1.TransactionStatus_TRANSACTION_STATUS_SUCCESS,
		BlockTimestamp: timestamppb.New(time.Unix(rpBlockTxTime, 0)),
	}
}

// blockWindow applies the indexer's paging and retention rules to one
// request for the fixture's block.
func (f *fakeTxListIndexer) blockWindow(page *indexerv1.PageRequest) (int, int, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pages = append(f.pages, page)
	switch f.mode {
	case txListUnpaged:
		return 0, f.n, "", nil
	case txListPrunedTx:
		return 0, 0, "", txListPruned(f.block + 1)
	}
	size := int(page.GetPageSize())
	if size == 0 {
		size = 25
	}
	size = min(size, 100)
	start := 0
	if c := page.GetCursor(); c != "" {
		start, _ = strconv.Atoi(c)
	}
	end := min(start+size, f.n)
	next := ""
	if end < f.n {
		next = strconv.Itoa(end)
	}
	return start, end, next, nil
}

func (f *fakeTxListIndexer) ListTransactions(_ context.Context, req *indexerv1.ListTransactionsRequest) (*indexerv1.ListTransactionsResponse, error) {
	if req.GetByBlock().GetNumber() != f.block {
		return &indexerv1.ListTransactionsResponse{Page: &indexerv1.PageResponse{}}, nil
	}
	start, end, next, err := f.blockWindow(req.GetPage())
	if err != nil {
		return nil, err
	}
	resp := &indexerv1.ListTransactionsResponse{Page: &indexerv1.PageResponse{NextCursor: next}}
	for i := start; i < end; i++ {
		resp.Transactions = append(resp.Transactions, f.blockTx(i))
	}
	return resp, nil
}

func (f *fakeTxListIndexer) block1() *indexerv1.Block {
	return &indexerv1.Block{Number: f.block, Hash: fmt.Sprintf("0x%064x", f.block), Timestamp: timestamppb.New(time.Unix(rpBlockTxTime, 0)), TransactionCount: uint32(f.total())}
}

func (f *fakeTxListIndexer) GetBlock(_ context.Context, req *indexerv1.GetBlockRequest) (*indexerv1.Block, error) {
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	if req.GetNumber() != f.block || mode == txListPrunedTx {
		return nil, status.Error(codes.NotFound, "block not found")
	}
	return f.block1(), nil
}

func (f *fakeTxListIndexer) ListBlocks(_ context.Context, req *indexerv1.ListBlocksRequest) (*indexerv1.ListBlocksResponse, error) {
	if b := req.GetBeforeNumber(); b != 0 && b <= f.block {
		return &indexerv1.ListBlocksResponse{Page: &indexerv1.PageResponse{}}, nil
	}
	return &indexerv1.ListBlocksResponse{Blocks: []*indexerv1.Block{f.block1()}, Page: &indexerv1.PageResponse{}}, nil
}

func (f *fakeTxListIndexer) BatchGetBlockTransactionCounts(_ context.Context, req *indexerv1.BatchGetBlockTransactionCountsRequest) (*indexerv1.BatchGetBlockTransactionCountsResponse, error) {
	out := map[uint64]uint32{}
	for _, b := range req.GetBlockNumbers() {
		if b == f.block {
			out[b] = uint32(f.total())
		}
	}
	return &indexerv1.BatchGetBlockTransactionCountsResponse{Counts: out}, nil
}

func (f *fakeTxListIndexer) GetTransaction(_ context.Context, req *indexerv1.GetTransactionRequest) (*indexerv1.Transaction, error) {
	f.mu.Lock()
	mode, n := f.mode, f.n
	f.mu.Unlock()
	if mode != txListPrunedTx && strings.HasPrefix(strings.ToLower(req.GetHash()), "0x00000000000000000000000000000000000000000000000000000000b10c") {
		i, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(req.GetHash()), "0x"), 16, 64)
		if err == nil && int(i)-0xb10c0000 >= 0 && int(i)-0xb10c0000 < n {
			return f.blockTx(int(i) - 0xb10c0000), nil
		}
	}
	if !strings.EqualFold(req.GetHash(), rpTx1) || mode == txListPrunedTx {
		return nil, status.Error(codes.NotFound, "transaction not found")
	}
	return &indexerv1.Transaction{
		Hash: rpTx1, BlockNumber: f.block, From: rpE, To: rpC, Input: rpData, Nonce: 7,
		Value: &indexerv1.BigInt{Value: "42"}, Status: indexerv1.TransactionStatus_TRANSACTION_STATUS_SUCCESS,
	}, nil
}

func (f *fakeTxListIndexer) ListLogs(_ context.Context, req *indexerv1.ListLogsRequest) (*indexerv1.ListLogsResponse, error) {
	start, end, next, err := f.window(req.GetByTxHash(), req.GetPage())
	if err != nil {
		return nil, err
	}
	resp := &indexerv1.ListLogsResponse{Page: &indexerv1.PageResponse{NextCursor: next}, TotalCount: int64(end - start)}
	if strings.EqualFold(req.GetByTxHash(), rpTx1) {
		resp.TotalCount = int64(f.total())
	}
	for i := start; i < end; i++ {
		l := rpLogs()[i%3]
		resp.Logs = append(resp.Logs, &indexerv1.Log{
			TransactionHash: rpTx1, LogIndex: uint32(i), Address: rpC, BlockNumber: f.block,
			Topics: []string{l.topics[0], l.topics[1], l.topics[2]}, Data: l.data,
		})
	}
	return resp, nil
}

func (f *fakeTxListIndexer) ListTokenTransfers(_ context.Context, req *indexerv1.ListTokenTransfersRequest) (*indexerv1.ListTokenTransfersResponse, error) {
	start, end, next, err := f.window(req.GetByTxHash(), req.GetPage())
	if err != nil {
		return nil, err
	}
	resp := &indexerv1.ListTokenTransfersResponse{Page: &indexerv1.PageResponse{NextCursor: next}, TotalCount: int64(end - start)}
	if strings.EqualFold(req.GetByTxHash(), rpTx1) {
		resp.TotalCount = int64(f.total())
	}
	for i := start; i < end; i++ {
		l := rpLogs()[i%3]
		resp.Transfers = append(resp.Transfers, &indexerv1.TokenTransfer{
			TransactionHash: rpTx1, LogIndex: uint32(i), TokenAddress: rpC, From: l.from, To: l.to,
			Value: &indexerv1.BigInt{Value: strconv.Itoa(l.value)}, BlockNumber: f.block,
			TokenType: indexerv1.TokenType_TOKEN_TYPE_ERC20,
		})
	}
	return resp, nil
}

func (f *fakeTxListIndexer) ListInternalTransactions(_ context.Context, req *indexerv1.ListInternalTransactionsRequest) (*indexerv1.ListInternalTransactionsResponse, error) {
	if req.GetByBlock() != nil {
		if req.GetByBlock().GetNumber() != f.block {
			return &indexerv1.ListInternalTransactionsResponse{Page: &indexerv1.PageResponse{}}, nil
		}
		start, end, next, err := f.blockWindow(req.GetPage())
		if err != nil {
			return nil, err
		}
		resp := &indexerv1.ListInternalTransactionsResponse{Page: &indexerv1.PageResponse{NextCursor: next}, TotalCount: int64(f.total())}
		for i := start; i < end; i++ {
			resp.InternalTransactions = append(resp.InternalTransactions, &indexerv1.InternalTransaction{
				TransactionHash: rpBlockTx(i), BlockNumber: f.block, TraceAddress: "0",
				From: rpC, To: rpP, Value: &indexerv1.BigInt{Value: "50"}, CallType: "CALL",
				BlockTimestamp: timestamppb.New(time.Unix(rpBlockTxTime, 0)),
			})
		}
		return resp, nil
	}
	start, end, next, err := f.window(req.GetByTxHash(), req.GetPage())
	if err != nil {
		return nil, err
	}
	resp := &indexerv1.ListInternalTransactionsResponse{Page: &indexerv1.PageResponse{NextCursor: next}, TotalCount: int64(end - start)}
	if strings.EqualFold(req.GetByTxHash(), rpTx1) {
		resp.TotalCount = int64(f.total())
	}
	for i := start; i < end; i++ {
		resp.InternalTransactions = append(resp.InternalTransactions, &indexerv1.InternalTransaction{
			TransactionHash: rpTx1, BlockNumber: f.block, TraceAddress: strconv.Itoa(i),
			From: rpC, To: rpP, Value: &indexerv1.BigInt{Value: "50"}, CallType: "CALL",
		})
	}
	return resp, nil
}

// useFakeIndexer serves the fixture's explorer through the production gRPC
// client (indexerclient.Backend) dialled to a fake indexer on loopback.
func (f *rpFixture) useFakeIndexer(t *testing.T) *fakeTxListIndexer {
	t.Helper()
	fake := &fakeTxListIndexer{block: uint64(f.block)}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gs := grpc.NewServer()
	indexerv1.RegisterIndexerServiceServer(gs, fake)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	sqlStore, ok := f.srv.explorerStore.(*explorer.Store)
	require.True(t, ok, "fixture explorer store must be the SQL store")
	backend, err := indexerclient.New(indexerclient.Config{IndexerURL: lis.Addr().String()}, sqlStore)
	require.NoError(t, err)
	// Closes the gRPC connection; the SQL store's second Close is a no-op.
	t.Cleanup(func() { _ = backend.Close() })
	f.srv.explorerStore = backend
	return fake
}

var txListEndpoints = []string{"logs", "transfers", "internal"}

func txListPath(endpoint string) string {
	return "/api/v1/explorer/transactions/" + rpTx1 + "/" + endpoint
}

// scaledIdx returns the row positions in [0, n) whose fixture pattern i%3 is
// in pattern.
func scaledIdx(n int, pattern ...int) []int {
	out := []int{}
	for i := 0; i < n; i++ {
		for _, p := range pattern {
			if i%3 == p {
				out = append(out, i)
			}
		}
	}
	return out
}

func explorerGetAll(t *testing.T, f *rpFixture, router *gin.Engine) map[string]map[string][]byte {
	t.Helper()
	out := map[string]map[string][]byte{}
	for _, name := range rpViewerNames {
		out[name] = map[string][]byte{}
		for _, ep := range txListEndpoints {
			code, body := f.explorerGet(t, router, f.viewers[name], txListPath(ep))
			require.Equal(t, http.StatusOK, code, "%s %s: %s", name, ep, body)
			out[name][ep] = body
		}
	}
	return out
}

// A paged indexer (after #93) must give every viewer the same redacted lists as
// an indexer that returns them whole (before #93): all 130 rows reach the
// redactor, past the indexer's first page, with the parent participants
// resolved as before.
func TestExplorerTxLists_IndexerPagesReadWhole(t *testing.T) {
	const n = 130
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()

	// Admitted log positions per viewer: the read-profile matrix
	// (TestReadProfile_EventLogs_Matrix, txLogs) scaled to 130 rows.
	wantLogs := map[rbac.ReadProfile]map[string][]int{
		rbac.ReadProfileStandard: {
			"participant": scaledIdx(n, 0, 1, 2), "payee": scaledIdx(n, 0), "ordinary": scaledIdx(n, 0, 1, 2),
			"contract_admin": scaledIdx(n, 0, 1, 2), "org_admin": scaledIdx(n, 0, 1, 2), "visibleto": scaledIdx(n, 0, 1, 2),
			"other_org": {}, "anonymous": {},
		},
		rbac.ReadProfileStrict: {
			"participant": scaledIdx(n, 0), "payee": scaledIdx(n, 0), "ordinary": {}, "contract_admin": {},
			"org_admin": scaledIdx(n, 2), "visibleto": {}, "other_org": {}, "anonymous": {},
		},
	}

	for _, profile := range []rbac.ReadProfile{rbac.ReadProfileStandard, rbac.ReadProfileStrict} {
		f.wireExplorer(profile)

		fake.set(txListUnpaged, n)
		whole := explorerGetAll(t, f, router)

		fake.set(txListPaged, n)
		paged := explorerGetAll(t, f, router)
		for _, p := range fake.requests() {
			require.EqualValues(t, 100, p.GetPageSize(), "%s: every list read asks for the indexer's page cap", profile)
		}

		fake.set(txListPrunedRetained, n)
		retained := explorerGetAll(t, f, router)

		for _, name := range rpViewerNames {
			v := f.viewers[name]
			for _, ep := range txListEndpoints {
				t.Run(fmt.Sprintf("%s/%s/%s", profile, name, ep), func(t *testing.T) {
					assert.JSONEq(t, string(whole[name][ep]), string(paged[name][ep]), "paged indexer: redacted list differs from the whole list")
					assert.JSONEq(t, string(whole[name][ep]), string(retained[name][ep]), "pruned indexer, retained transaction: redacted list differs from the whole list")
				})
			}
			t.Run(fmt.Sprintf("%s/%s/admitted", profile, name), func(t *testing.T) {
				var logs []explorer.Log
				require.NoError(t, json.Unmarshal(paged[name]["logs"], &logs))
				got := []int{}
				for _, l := range logs {
					got = append(got, l.LogIndex)
					src := rpLogs()[l.LogIndex%3]
					require.NotNil(t, l.Topic1)
					require.NotNil(t, l.Topic2)
					assert.Equal(t, rpMaskedTopic(v, src.from), strings.ToLower(*l.Topic1), "log %d from", l.LogIndex)
					assert.Equal(t, rpMaskedTopic(v, src.to), strings.ToLower(*l.Topic2), "log %d to", l.LogIndex)
				}
				assert.Equal(t, wantLogs[profile][name], got, "admitted logs")
				for _, other := range []string{rpQ, rpR} {
					assert.False(t, rpHasAddr(paged[name]["logs"], other), "logs include %s", other)
				}

				if profile == rbac.ReadProfileStrict {
					// Strict admits a transfer only when the Transfer log it
					// derives from is admitted: that needs the parent's whole
					// log list too (explorer.TxDataResolver).
					var transfers []explorer.TokenTransfer
					require.NoError(t, json.Unmarshal(paged[name]["transfers"], &transfers))
					wantT := map[string][]int{"participant": scaledIdx(n, 0), "payee": scaledIdx(n, 0), "org_admin": scaledIdx(n, 2)}[name]
					if wantT == nil {
						wantT = []int{}
					}
					gotT := []int{}
					for _, tr := range transfers {
						gotT = append(gotT, tr.LogIndex)
					}
					assert.Equal(t, wantT, gotT, "admitted transfers")

					var internals []explorer.InternalTransaction
					require.NoError(t, json.Unmarshal(paged[name]["internal"], &internals))
					if name == "participant" {
						assert.Len(t, internals, n, "internal calls of the participant's transaction")
						assert.False(t, rpHasAddr(paged[name]["internal"], rpP), "internal calls include the payee")
					} else {
						assert.Empty(t, internals, "internal calls of another user's transaction")
					}
				}
			})
		}
	}
}

// A transaction below the indexer's retention floor answers HISTORY_PRUNED.
// The explorer endpoints answer 200 with an empty list, for every viewer: not
// an error, and never part of a list.
func TestExplorerTxLists_PrunedHistoryIsEmpty(t *testing.T) {
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()
	for _, profile := range []rbac.ReadProfile{rbac.ReadProfileStandard, rbac.ReadProfileStrict} {
		f.wireExplorer(profile)
		fake.set(txListPrunedTx, 130)
		for _, name := range rpViewerNames {
			for _, ep := range txListEndpoints {
				t.Run(fmt.Sprintf("%s/%s/%s", profile, name, ep), func(t *testing.T) {
					code, body := f.explorerGet(t, router, f.viewers[name], txListPath(ep))
					require.Equal(t, http.StatusOK, code, string(body))
					assert.JSONEq(t, `[]`, string(body))
				})
			}
		}
	}
}

// Past the row cap the endpoints fail closed: an opaque 500 with no rows and
// no indexer or internal error text.
func TestExplorerTxLists_RowCapFailsClosed(t *testing.T) {
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()
	f.wireExplorer(rbac.ReadProfileStandard)
	fake.set(txListPaged, indexerclient.MaxTxListRows+1)
	for _, ep := range txListEndpoints {
		t.Run(ep, func(t *testing.T) {
			code, body := f.explorerGet(t, router, f.viewers["participant"], txListPath(ep))
			require.Equal(t, http.StatusInternalServerError, code, string(body))
			for _, leak := range []string{rpC, rpE, rpP, rpTx1, "indexer", "exceeds", "row cap", "rpc error"} {
				assert.NotContains(t, strings.ToLower(string(body)), strings.ToLower(leak), "500 body leaks %q", leak)
			}
		})
	}
}

func blockListPaths(block int64) map[string]string {
	return map[string]string{
		"transactions": fmt.Sprintf("/api/v1/explorer/blocks/%d/transactions", block),
		"internal":     fmt.Sprintf("/api/v1/explorer/blocks/%d/internal", block),
		"block":        fmt.Sprintf("/api/v1/explorer/blocks/%d", block),
	}
}

func explorerGetBlockLists(t *testing.T, f *rpFixture, router *gin.Engine) map[string]map[string][]byte {
	t.Helper()
	out := map[string]map[string][]byte{}
	for _, name := range rpViewerNames {
		out[name] = map[string][]byte{}
		for key, path := range blockListPaths(f.block) {
			code, body := f.explorerGet(t, router, f.viewers[name], path)
			require.Equal(t, http.StatusOK, code, "%s %s: %s", name, key, body)
			out[name][key] = body
		}
	}
	return out
}

// A block's transactions and internal transactions read from a paged indexer
// give every viewer the same redacted lists, and the same visible transaction
// count on the block, as an indexer that returns them whole: all 130 rows
// reach the redactor and the count.
func TestExplorerBlockLists_IndexerPagesReadWhole(t *testing.T) {
	const n = 130
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()

	for _, profile := range []rbac.ReadProfile{rbac.ReadProfileStandard, rbac.ReadProfileStrict} {
		f.wireExplorer(profile)

		fake.set(txListUnpaged, n)
		whole := explorerGetBlockLists(t, f, router)

		fake.set(txListPaged, n)
		paged := explorerGetBlockLists(t, f, router)
		for _, p := range fake.requests() {
			require.EqualValues(t, 100, p.GetPageSize(), "%s: every list read asks for the indexer's page cap", profile)
		}

		fake.set(txListPrunedRetained, n)
		retained := explorerGetBlockLists(t, f, router)

		for _, name := range rpViewerNames {
			for key := range blockListPaths(f.block) {
				t.Run(fmt.Sprintf("%s/%s/%s", profile, name, key), func(t *testing.T) {
					assert.JSONEq(t, string(whole[name][key]), string(paged[name][key]), "paged indexer: response differs from the whole list")
					assert.JSONEq(t, string(whole[name][key]), string(retained[name][key]), "pruned indexer, retained block: response differs from the whole list")
				})
			}
		}

		// The participant sent the 65 even-numbered transactions; they all
		// reach them, including those past the indexer's first page.
		t.Run(fmt.Sprintf("%s/participant/own transactions", profile), func(t *testing.T) {
			var txs []explorer.Transaction
			require.NoError(t, json.Unmarshal(paged["participant"]["transactions"], &txs))
			own := map[string]bool{}
			for _, tx := range txs {
				if strings.EqualFold(tx.From, rpE) {
					own[strings.ToLower(tx.Hash)] = true
				}
			}
			for i := 0; i < n; i += 2 {
				assert.True(t, own[rpBlockTx(i)], "own transaction %d missing", i)
			}
			if profile == rbac.ReadProfileStrict {
				assert.Len(t, txs, n/2, "strict: only the participant's own transactions")
				var block explorer.Block
				require.NoError(t, json.Unmarshal(paged["participant"]["block"], &block))
				assert.Equal(t, n/2, block.TransactionCount, "strict: visible transaction count of the block")
			}
		})
	}
}

// A block below the indexer's retention floor has empty transaction and
// internal transaction lists for every viewer: 200, not an error.
func TestExplorerBlockLists_PrunedHistoryIsEmpty(t *testing.T) {
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()
	paths := blockListPaths(f.block)
	for _, profile := range []rbac.ReadProfile{rbac.ReadProfileStandard, rbac.ReadProfileStrict} {
		f.wireExplorer(profile)
		fake.set(txListPrunedTx, 130)
		for _, name := range rpViewerNames {
			for _, key := range []string{"transactions", "internal"} {
				t.Run(fmt.Sprintf("%s/%s/%s", profile, name, key), func(t *testing.T) {
					code, body := f.explorerGet(t, router, f.viewers[name], paths[key])
					require.Equal(t, http.StatusOK, code, string(body))
					assert.JSONEq(t, `[]`, string(body))
				})
			}
		}
	}
}

// Past the row cap a block's lists fail closed with an opaque 500, while the
// block itself and the blocks list still answer, with a visible transaction
// count of 0 for that block.
func TestExplorerBlockLists_RowCapFailsClosed(t *testing.T) {
	f := setupRPFixture(t)
	fake := f.useFakeIndexer(t)
	router := f.explorerRouter()
	f.wireExplorer(rbac.ReadProfileStandard)
	fake.set(txListPaged, indexerclient.MaxTxListRows+1)
	paths := blockListPaths(f.block)
	v := f.viewers["participant"]
	for _, key := range []string{"transactions", "internal"} {
		t.Run(key, func(t *testing.T) {
			code, body := f.explorerGet(t, router, v, paths[key])
			require.Equal(t, http.StatusInternalServerError, code, string(body))
			for _, leak := range []string{rpC, rpE, rpP, rpBlockTx(0), "indexer", "exceeds", "row cap", "rpc error"} {
				assert.NotContains(t, strings.ToLower(string(body)), strings.ToLower(leak), "500 body leaks %q", leak)
			}
		})
	}
	t.Run("block", func(t *testing.T) {
		code, body := f.explorerGet(t, router, v, paths["block"])
		require.Equal(t, http.StatusOK, code, string(body))
		var block explorer.Block
		require.NoError(t, json.Unmarshal(body, &block))
		assert.Zero(t, block.TransactionCount, "an over-cap block counts 0 visible transactions")
	})
	t.Run("blocks list", func(t *testing.T) {
		code, body := f.explorerGet(t, router, v, "/api/v1/explorer/blocks?limit=5")
		require.Equal(t, http.StatusOK, code, string(body))
		var blocks []explorer.Block
		require.NoError(t, json.Unmarshal(body, &blocks))
		require.Len(t, blocks, 1)
		assert.Zero(t, blocks[0].TransactionCount, "an over-cap block counts 0 visible transactions")
	})
}
