package indexerclient

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	indexerv1 "privacy-proxy/gen/go/chain_indexer/v1"
	"privacy-proxy/internal/explorer"
)

// txListFake serves one transaction's logs, token transfers and internal
// transactions the way ops-indexer does. By default it behaves like the
// indexer after #93: it pages (page_size 0 means 25, capped at clamp) and
// returns an opaque cursor. unpaged reproduces the indexer before #93: every
// row in one response, no cursor. With floor > 0 the indexer has pruned the
// history below floor and follows its retention rules (docs/API.md "History
// retention"): an empty list answers HISTORY_PRUNED, and the last page of a
// non-empty list carries a terminal cursor that answers HISTORY_PRUNED. Every
// response carries total_count, the transaction's row count, as both indexers
// do; noCount models an indexer that predates the field.
type txListFake struct {
	indexerv1.IndexerServiceClient

	n       int            // rows of each kind the transaction has
	nByHash map[string]int // rows per transaction hash, where set (overrides n)
	block   uint64         // block of the transaction and of all its rows
	clamp   int32          // server page-size cap
	unpaged bool           // indexer before #93

	floor uint64 // > 0: history below floor is pruned

	// pruneAt answers the call with this 1-based number with HISTORY_PRUNED
	// for floor pruneFloor, as if retention moved between two pages.
	pruneAt    int
	pruneFloor uint64

	failAt  int   // answers the call with this 1-based number with failErr
	failErr error // returned at failAt

	repeatCursor   bool // misbehaving server: always returns the first cursor again
	emptyWithToken bool // misbehaving server: an empty page that still has a cursor
	noCount        bool // indexer without total_count: the field reads 0

	// reorgAt: from this 1-based call on, the transaction's rows are gone
	// (a reorg removed its block between two pages) and total_count reads 0.
	reorgAt int
	// reincludeAt: from this 1-based call on, the transaction was re-included
	// at the same height: its rows have new ids, so the seek returns the
	// previous page's last row again, and they carry the new block's
	// timestamp unless reincludeSameTime is set.
	reincludeAt       int
	reincludeSameTime bool
	// moveAt: from this 1-based call on, the transaction sits in block+1
	// (it was re-included in another block between two pages).
	moveAt int
	// countDriftAt: from this 1-based call on, total_count reads n+1.
	countDriftAt int
	// countShort: total_count reads this many rows fewer than the list has.
	countShort int

	// The block itself (GetBlock), as read after a block list's walk.
	blockGone    bool  // NotFound: the block disappeared (a reorg)
	blockRetimed bool  // another timestamp: the block was replaced (a reorg)
	blockErr     error // any other answer
	blockCalls   int

	calls []*indexerv1.PageRequest
}

const terminalCursor = "terminal"

func historyPrunedErr(floor uint64) error {
	st := status.New(codes.OutOfRange, "history pruned before block "+strconv.FormatUint(floor, 10))
	d, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   "HISTORY_PRUNED",
		Domain:   "indexer.ops",
		Metadata: map[string]string{"history_from_block": strconv.FormatUint(floor, 10)},
	})
	if err != nil {
		panic(err)
	}
	return d.Err()
}

type txListWindow struct {
	start, end int
	next       string
	count      int64
	block      uint64
	time       *timestamppb.Timestamp
}

// txListTime is the timestamp of the transaction's block.
const txListTime = 1_700_000_000

// window returns the rows [start, end) the request gets, the next cursor, the
// total_count and the rows' block.
//
// A block list (byBlock) names its block explicitly, so it follows the
// indexer's rules for explicit targets: HISTORY_PRUNED only when the block is
// below the floor, and no terminal cursor on a retained block.
func (f *txListFake) window(hash string, byBlock bool, page *indexerv1.PageRequest) (txListWindow, error) {
	n := f.n
	if m, ok := f.nByHash[hash]; ok {
		n = m
	}
	w, err := f.serve(n, byBlock, page)
	if err != nil {
		return w, err
	}
	call := len(f.calls)
	w.count = int64(n - f.countShort)
	if f.countDriftAt > 0 && call >= f.countDriftAt {
		w.count++
	}
	if f.noCount || (f.reorgAt > 0 && call >= f.reorgAt) {
		w.count = 0
	}
	w.block = f.block
	if f.moveAt > 0 && call >= f.moveAt {
		w.block = f.block + 1
	}
	w.time = timestamppb.New(time.Unix(txListTime, 0))
	if f.reincludeAt > 0 && call >= f.reincludeAt && !f.reincludeSameTime {
		w.time = timestamppb.New(time.Unix(txListTime+12, 0))
	}
	return w, nil
}

func (f *txListFake) serve(n int, byBlock bool, page *indexerv1.PageRequest) (txListWindow, error) {
	f.calls = append(f.calls, page)
	call := len(f.calls)
	if f.failAt == call {
		return txListWindow{}, f.failErr
	}
	if f.pruneAt == call {
		return txListWindow{}, historyPrunedErr(f.pruneFloor)
	}
	if f.unpaged {
		return txListWindow{end: n}, nil
	}
	if f.emptyWithToken {
		return txListWindow{next: "more"}, nil
	}
	cursor := page.GetCursor()
	pruned := f.floor > 0
	if f.reorgAt > 0 && call >= f.reorgAt {
		// No rows left; on a pruned database an empty by-transaction page is
		// pruned history.
		if pruned && !byBlock {
			return txListWindow{}, historyPrunedErr(f.floor)
		}
		return txListWindow{}, nil
	}
	if cursor == terminalCursor {
		return txListWindow{}, historyPrunedErr(f.floor)
	}
	if pruned && (f.block < f.floor || (!byBlock && n == 0)) {
		return txListWindow{}, historyPrunedErr(f.floor)
	}
	size := page.GetPageSize()
	if size == 0 {
		size = 25
	}
	if size > f.clamp {
		size = f.clamp
	}
	start := 0
	if cursor != "" {
		start, _ = strconv.Atoi(cursor)
		if f.reincludeAt > 0 && call >= f.reincludeAt {
			start--
		}
	}
	end := min(start+int(size), n)
	next := ""
	switch {
	case f.repeatCursor && end < n:
		next = strconv.Itoa(int(size))
	case end < n:
		next = strconv.Itoa(end)
	case pruned && !byBlock:
		next = terminalCursor
	}
	return txListWindow{start: start, end: end, next: next}, nil
}

func (f *txListFake) ListLogs(_ context.Context, req *indexerv1.ListLogsRequest, _ ...grpc.CallOption) (*indexerv1.ListLogsResponse, error) {
	w, err := f.window(req.GetByTxHash(), false, req.GetPage())
	if err != nil {
		return nil, err
	}
	var rows []*indexerv1.Log
	for i := w.start; i < w.end; i++ {
		rows = append(rows, &indexerv1.Log{TransactionHash: req.GetByTxHash(), LogIndex: uint32(i), BlockNumber: w.block, BlockTimestamp: w.time})
	}
	return &indexerv1.ListLogsResponse{Logs: rows, Page: &indexerv1.PageResponse{NextCursor: w.next}, TotalCount: w.count}, nil
}

func (f *txListFake) ListTokenTransfers(_ context.Context, req *indexerv1.ListTokenTransfersRequest, _ ...grpc.CallOption) (*indexerv1.ListTokenTransfersResponse, error) {
	w, err := f.window(req.GetByTxHash(), false, req.GetPage())
	if err != nil {
		return nil, err
	}
	var rows []*indexerv1.TokenTransfer
	for i := w.start; i < w.end; i++ {
		rows = append(rows, &indexerv1.TokenTransfer{TransactionHash: req.GetByTxHash(), LogIndex: uint32(i), BlockNumber: w.block, BlockTimestamp: w.time})
	}
	return &indexerv1.ListTokenTransfersResponse{Transfers: rows, Page: &indexerv1.PageResponse{NextCursor: w.next}, TotalCount: w.count}, nil
}

func (f *txListFake) ListInternalTransactions(_ context.Context, req *indexerv1.ListInternalTransactionsRequest, _ ...grpc.CallOption) (*indexerv1.ListInternalTransactionsResponse, error) {
	w, err := f.window(req.GetByTxHash(), req.GetByBlock() != nil, req.GetPage())
	if err != nil {
		return nil, err
	}
	var rows []*indexerv1.InternalTransaction
	for i := w.start; i < w.end; i++ {
		rows = append(rows, &indexerv1.InternalTransaction{TransactionHash: req.GetByTxHash(), TraceAddress: strconv.Itoa(i), BlockNumber: w.block, BlockTimestamp: w.time})
	}
	return &indexerv1.ListInternalTransactionsResponse{InternalTransactions: rows, Page: &indexerv1.PageResponse{NextCursor: w.next}, TotalCount: w.count}, nil
}

func (f *txListFake) ListTransactions(_ context.Context, req *indexerv1.ListTransactionsRequest, _ ...grpc.CallOption) (*indexerv1.ListTransactionsResponse, error) {
	if req.GetByBlock().GetNumber() != f.block {
		return &indexerv1.ListTransactionsResponse{Page: &indexerv1.PageResponse{}}, nil
	}
	w, err := f.window("", true, req.GetPage())
	if err != nil {
		return nil, err
	}
	// ListTransactionsResponse has no total_count.
	var rows []*indexerv1.Transaction
	for i := w.start; i < w.end; i++ {
		rows = append(rows, &indexerv1.Transaction{Hash: "0x" + strconv.FormatInt(int64(i), 16), BlockNumber: w.block, TransactionIndex: uint32(i), BlockTimestamp: w.time, From: txListSender})
	}
	return &indexerv1.ListTransactionsResponse{Transactions: rows, Page: &indexerv1.PageResponse{NextCursor: w.next}}, nil
}

func (f *txListFake) GetBlock(_ context.Context, req *indexerv1.GetBlockRequest, _ ...grpc.CallOption) (*indexerv1.Block, error) {
	f.blockCalls++
	switch {
	case f.blockErr != nil:
		return nil, f.blockErr
	case f.blockGone || req.GetNumber() != f.block || (f.reorgAt > 0 && len(f.calls) >= f.reorgAt):
		return nil, status.Error(codes.NotFound, "block not found")
	}
	ts := int64(txListTime)
	if f.blockRetimed || (f.reincludeAt > 0 && len(f.calls) >= f.reincludeAt && !f.reincludeSameTime) {
		ts += 12
	}
	return &indexerv1.Block{Number: f.block, Timestamp: timestamppb.New(time.Unix(ts, 0))}, nil
}

func (f *txListFake) BatchGetBlockTransactionCounts(_ context.Context, req *indexerv1.BatchGetBlockTransactionCountsRequest, _ ...grpc.CallOption) (*indexerv1.BatchGetBlockTransactionCountsResponse, error) {
	out := map[uint64]uint32{}
	for _, b := range req.GetBlockNumbers() {
		if b == f.block {
			out[b] = uint32(f.n)
		}
	}
	return &indexerv1.BatchGetBlockTransactionCountsResponse{Counts: out}, nil
}

// txListSender sends every transaction of the fake's block.
const txListSender = "0x00000000000000000000000000000000000000aa"

const txListHash = "0x00000000000000000000000000000000000000000000000000000000000a0130"

// txListKinds reads one kind of a transaction's list through the Backend and
// returns each row's position (log index, or trace address for internal
// transactions) in the order received.
var txListKinds = []struct {
	name string
	read func(context.Context, *Backend) ([]int, error)
}{
	{"logs", func(ctx context.Context, b *Backend) ([]int, error) {
		rows, err := b.GetLogsByTransaction(ctx, txListHash)
		out := []int{}
		for _, r := range rows {
			out = append(out, r.LogIndex)
		}
		return out, err
	}},
	{"transfers", func(ctx context.Context, b *Backend) ([]int, error) {
		rows, err := b.GetTransfersByTransaction(ctx, txListHash)
		out := []int{}
		for _, r := range rows {
			out = append(out, r.LogIndex)
		}
		return out, err
	}},
	{"internal", func(ctx context.Context, b *Backend) ([]int, error) {
		rows, err := b.GetInternalTransactionsByTx(ctx, txListHash)
		out := []int{}
		for _, r := range rows {
			i, convErr := strconv.Atoi(r.TraceAddress)
			if convErr != nil {
				return nil, convErr
			}
			out = append(out, i)
		}
		return out, err
	}},
}

func seq(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A transaction's lists must be read whole: the indexer pages them since #93
// (25 rows when no page is sent), and the client must follow next_cursor past
// the first page, whatever cap the server applies, and still read an indexer
// from before #93 that returns every row in one response.
func TestTxLists_ReadWhole(t *testing.T) {
	cases := []struct {
		name      string
		fake      txListFake
		wantCalls int
	}{
		{"130 rows in pages of 100", txListFake{n: 130, block: 500, clamp: 100}, 2},
		{"server cap below the requested page", txListFake{n: 130, block: 500, clamp: 7}, 19},
		{"exactly one full page", txListFake{n: 100, block: 500, clamp: 100}, 1},
		{"no rows", txListFake{n: 0, block: 500, clamp: 100}, 1},
		{"indexer before #93: everything, no cursor", txListFake{n: 130, block: 500, clamp: 100, unpaged: true}, 1},
		{"indexer without total_count", txListFake{n: 130, block: 500, clamp: 100, noCount: true}, 2},
	}
	for _, kind := range txListKinds {
		for _, tc := range cases {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				fake := tc.fake
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !equalInts(got, seq(fake.n)) {
					t.Fatalf("read %d rows %v, want all %d in order", len(got), got, fake.n)
				}
				if len(fake.calls) != tc.wantCalls {
					t.Fatalf("made %d calls, want %d", len(fake.calls), tc.wantCalls)
				}
				for i, p := range fake.calls {
					if p.GetPageSize() != txListPageSize {
						t.Fatalf("call %d asked for page size %d, want %d (the indexer's cap)", i+1, p.GetPageSize(), txListPageSize)
					}
				}
			})
		}
	}
}

// Past MaxTxListRows the read fails and returns no rows: a partial list must
// never reach the redactor or a client.
func TestTxLists_RowCap(t *testing.T) {
	if MaxTxListRows != 20000 {
		t.Fatalf("MaxTxListRows = %d, want 20000 (the bound of ops-indexer's v2 child lists)", MaxTxListRows)
	}
	for _, kind := range txListKinds {
		t.Run(kind.name+"/at the cap", func(t *testing.T) {
			fake := txListFake{n: MaxTxListRows, block: 500, clamp: 100}
			got, err := kind.read(context.Background(), &Backend{client: &fake})
			if err != nil {
				t.Fatalf("unexpected error at exactly the cap: %v", err)
			}
			if len(got) != MaxTxListRows {
				t.Fatalf("read %d rows, want %d", len(got), MaxTxListRows)
			}
		})
		for name, fake := range map[string]txListFake{
			"paged":                       {n: MaxTxListRows + 1, block: 500, clamp: 100},
			"indexer before #93":          {n: MaxTxListRows + 1, block: 500, clamp: 100, unpaged: true},
			"indexer without total_count": {n: MaxTxListRows + 1, block: 500, clamp: 100, noCount: true},
		} {
			t.Run(kind.name+"/over the cap/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if !errors.Is(err, ErrTxListTooLarge) {
					t.Fatalf("err = %v, want ErrTxListTooLarge", err)
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows with the error, want none", len(got))
				}
			})
		}
	}
}

// A server that does not advance its cursor must not loop the client forever
// or hand back duplicated rows.
func TestTxLists_CursorMustAdvance(t *testing.T) {
	for _, kind := range txListKinds {
		for name, fake := range map[string]txListFake{
			"repeated cursor":       {n: 300, block: 500, clamp: 100, repeatCursor: true},
			"empty page with token": {n: 300, block: 500, clamp: 100, emptyWithToken: true},
		} {
			t.Run(kind.name+"/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if err == nil {
					t.Fatalf("no error; read %d rows", len(got))
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows with the error, want none", len(got))
				}
				if len(fake.calls) > 3 {
					t.Fatalf("made %d calls; the client must stop at the first cursor that does not advance", len(fake.calls))
				}
			})
		}
	}
}

// Pruned history (ops-indexer PRUNE_RETAIN_BLOCKS, OutOfRange / HISTORY_PRUNED)
// ends a transaction's list without an error. A list the client cannot prove
// complete is answered empty, never in part.
func TestTxLists_HistoryPruned(t *testing.T) {
	cases := []struct {
		name      string
		fake      txListFake
		want      []int
		wantCalls int
	}{
		// The transaction's block is below the floor: nothing is left.
		{"transaction below the floor", txListFake{n: 130, block: 500, clamp: 100, floor: 1000}, []int{}, 1},
		// A retained transaction without rows: the indexer cannot tell it
		// from a pruned one and answers HISTORY_PRUNED.
		{"retained transaction without rows", txListFake{n: 0, block: 1500, clamp: 100, floor: 1000}, []int{}, 1},
		// A retained transaction: the last page carries a terminal cursor
		// that would answer HISTORY_PRUNED. total_count shows every row was
		// read, so the client stops before it.
		{"retained transaction, 130 rows", txListFake{n: 130, block: 1500, clamp: 100, floor: 1000}, seq(130), 2},
		{"retained transaction, one full page", txListFake{n: 100, block: 1500, clamp: 100, floor: 1000}, seq(100), 1},
		{"retained transaction at the floor", txListFake{n: 5, block: 1000, clamp: 100, floor: 1000}, seq(5), 1},
		// Retention moved past the transaction between two pages: the rows
		// read are only part of the list.
		{"pruned between pages", txListFake{n: 130, block: 1500, clamp: 100, pruneAt: 2, pruneFloor: 1501}, []int{}, 2},
		// A reorg removed the transaction between two pages of a pruned
		// database: the indexer answers HISTORY_PRUNED, the rows read are
		// part of a list that no longer exists.
		{"reorg between pages, pruned database", txListFake{n: 130, block: 1500, clamp: 100, floor: 1000, reorgAt: 2}, []int{}, 2},
		// Without total_count the terminal cursor cannot be told from a list
		// that lost rows: the answer is empty, never in part.
		{"retained transaction, indexer without total_count", txListFake{n: 130, block: 1500, clamp: 100, floor: 1000, noCount: true}, []int{}, 3},
	}
	for _, kind := range txListKinds {
		for _, tc := range cases {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				fake := tc.fake
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if err != nil {
					t.Fatalf("pruned history must not be an error, got %v", err)
				}
				if !equalInts(got, tc.want) {
					t.Fatalf("read %d rows %v, want %d", len(got), got, len(tc.want))
				}
				if len(fake.calls) != tc.wantCalls {
					t.Fatalf("made %d calls, want %d", len(fake.calls), tc.wantCalls)
				}
			})
		}
	}
}

// A list that changes while it is read (a reorg between two pages) is not
// returned in part: rows lost, rows moved to another block, or a total that
// changes fail the read.
func TestTxLists_ChangedBetweenPages(t *testing.T) {
	for _, kind := range txListKinds {
		for name, fake := range map[string]txListFake{
			"rows gone after the first page":        {n: 130, block: 1500, clamp: 100, reorgAt: 2},
			"transaction moved to another block":    {n: 130, block: 1500, clamp: 100, moveAt: 2},
			"total_count changed between two pages": {n: 130, block: 1500, clamp: 100, countDriftAt: 2},
			// Re-included at the same height and second: the boundary row
			// comes back, one row more than total_count.
			"re-included, boundary row read twice": {n: 130, block: 1500, clamp: 100, reincludeAt: 2, reincludeSameTime: true},
			// Re-included at the same height: the duplicated boundary row and
			// the row never read cancel out in the count; the new block's
			// timestamp gives it away.
			"re-included, count matches": {n: 300, block: 1500, clamp: 100, reincludeAt: 2},
		} {
			t.Run(kind.name+"/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if err == nil {
					t.Fatalf("no error; read %d rows", len(got))
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows with the error, want none", len(got))
				}
			})
		}
	}
}

// Rows past total_count stop the walk at once instead of reading on to the
// end or the row cap.
func TestTxLists_StopsAtFirstRowPastTotal(t *testing.T) {
	for _, kind := range txListKinds {
		t.Run(kind.name, func(t *testing.T) {
			fake := txListFake{n: 400, block: 1500, clamp: 100, countShort: 150}
			got, err := kind.read(context.Background(), &Backend{client: &fake})
			if !errors.Is(err, errTxListChanged) {
				t.Fatalf("err = %v, want errTxListChanged", err)
			}
			if len(got) != 0 {
				t.Fatalf("returned %d rows with the error, want none", len(got))
			}
			if len(fake.calls) != 3 {
				t.Fatalf("made %d calls, want 3: the third page passes total_count", len(fake.calls))
			}
		})
	}
}

// A bare OutOfRange (the indexer could not attach its ErrorInfo) is pruned
// history too, but without the floor a list cannot be proven complete. An
// OutOfRange that names another reason, and every other status, stays an error.
func TestTxLists_PrunedStatusClassification(t *testing.T) {
	bare := status.Error(codes.OutOfRange, "history pruned")
	other, err := status.New(codes.OutOfRange, "x").WithDetails(&errdetails.ErrorInfo{Reason: "SOMETHING_ELSE", Domain: "indexer.ops"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		fake    txListFake
		wantErr bool
	}{
		{"bare OutOfRange on the first page", txListFake{n: 130, block: 1500, clamp: 100, failAt: 1, failErr: bare}, false},
		{"bare OutOfRange on a continuation", txListFake{n: 130, block: 1500, clamp: 100, failAt: 2, failErr: bare}, false},
		{"OutOfRange with another reason", txListFake{n: 130, block: 1500, clamp: 100, failAt: 1, failErr: other.Err()}, true},
		{"Unavailable on the first page", txListFake{n: 130, block: 1500, clamp: 100, failAt: 1, failErr: status.Error(codes.Unavailable, "down")}, true},
		{"Unavailable on a continuation", txListFake{n: 130, block: 1500, clamp: 100, failAt: 2, failErr: status.Error(codes.Unavailable, "down")}, true},
		{"InvalidArgument cursor on a continuation", txListFake{n: 130, block: 1500, clamp: 100, failAt: 2, failErr: status.Error(codes.InvalidArgument, "cursor does not match this query; restart pagination")}, true},
	}
	for _, kind := range txListKinds {
		for _, tc := range cases {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				fake := tc.fake
				got, err := kind.read(context.Background(), &Backend{client: &fake})
				if tc.wantErr != (err != nil) {
					t.Fatalf("err = %v, want error: %v", err, tc.wantErr)
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows, want none", len(got))
				}
			})
		}
	}
}

// The strict profile's batched log lookup (explorer.TxDataBatchResolver) reads
// each transaction's logs whole as well.
func TestGetLogsByTransactions_ReadsEachWhole(t *testing.T) {
	fake := txListFake{n: 130, block: 500, clamp: 100}
	logs, err := (&Backend{client: &fake}).GetLogsByTransactions(context.Background(), []string{txListHash, txListHash})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(logs) != 260 {
		t.Fatalf("read %d logs for two transactions of 130, want 260", len(logs))
	}
}

// In the batch, a transaction over the row cap contributes no logs instead of
// failing the batch: the strict profile then admits none of its transfers,
// and the feed page that lists them is still served. Any other error still
// fails the batch.
func TestGetLogsByTransactions_OversizedTransactionContributesNone(t *testing.T) {
	const big = "0x00000000000000000000000000000000000000000000000000000000000b1600"
	fake := txListFake{block: 500, clamp: 100, nByHash: map[string]int{txListHash: 130, big: MaxTxListRows + 1}}
	logs, err := (&Backend{client: &fake}).GetLogsByTransactions(context.Background(), []string{big, txListHash})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(logs) != 130 {
		t.Fatalf("read %d logs, want the 130 of the transaction under the cap", len(logs))
	}
	for _, l := range logs {
		if l.TxHash != txListHash {
			t.Fatalf("log of %s returned; the oversized transaction must contribute none", l.TxHash)
		}
	}

	failing := txListFake{n: 130, block: 500, clamp: 100, failAt: 2, failErr: status.Error(codes.Unavailable, "down")}
	if _, err := (&Backend{client: &failing}).GetLogsByTransactions(context.Background(), []string{txListHash}); err == nil {
		t.Fatal("an indexer failure must still fail the batch")
	}
}

// blockListKinds reads one of a block's lists through the Backend and returns
// each row's position (transaction index, or trace address for internal
// transactions) in the order received.
var blockListKinds = []struct {
	name string
	read func(context.Context, *Backend, uint64) ([]int, error)
}{
	{"block transactions", func(ctx context.Context, b *Backend, block uint64) ([]int, error) {
		rows, err := b.GetTransactionsByBlock(ctx, block)
		out := []int{}
		for _, r := range rows {
			out = append(out, r.TxIndex)
		}
		return out, err
	}},
	{"block internal", func(ctx context.Context, b *Backend, block uint64) ([]int, error) {
		rows, err := b.GetInternalTransactionsByBlock(ctx, block)
		out := []int{}
		for _, r := range rows {
			i, convErr := strconv.Atoi(r.TraceAddress)
			if convErr != nil {
				return nil, convErr
			}
			out = append(out, i)
		}
		return out, err
	}},
}

// A block's transactions and internal transactions are read whole as well,
// past the indexer's first page and from an indexer before #93. A block is an
// explicit target, so a retained block on a pruned indexer has no terminal
// cursor to stop before.
func TestBlockLists_ReadWhole(t *testing.T) {
	cases := []struct {
		name      string
		fake      txListFake
		want      []int
		wantCalls int
	}{
		{"130 rows in pages of 100", txListFake{n: 130, block: 500, clamp: 100}, seq(130), 2},
		{"server cap below the requested page", txListFake{n: 130, block: 500, clamp: 7}, seq(130), 19},
		{"exactly one full page", txListFake{n: 100, block: 500, clamp: 100}, seq(100), 1},
		{"no rows", txListFake{n: 0, block: 500, clamp: 100}, []int{}, 1},
		{"indexer before #93: everything, no cursor", txListFake{n: 130, block: 500, clamp: 100, unpaged: true}, seq(130), 1},
		{"pruned indexer, retained block", txListFake{n: 130, block: 1500, clamp: 100, floor: 1000}, seq(130), 2},
		{"pruned indexer, retained block without rows", txListFake{n: 0, block: 1500, clamp: 100, floor: 1000}, []int{}, 1},
	}
	for _, kind := range blockListKinds {
		for _, tc := range cases {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				fake := tc.fake
				got, err := kind.read(context.Background(), &Backend{client: &fake}, fake.block)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !equalInts(got, tc.want) {
					t.Fatalf("read %d rows %v, want %d", len(got), got, len(tc.want))
				}
				if len(fake.calls) != tc.wantCalls {
					t.Fatalf("made %d calls, want %d", len(fake.calls), tc.wantCalls)
				}
				for i, p := range fake.calls {
					if p.GetPageSize() != txListPageSize {
						t.Fatalf("call %d asked for page size %d, want %d", i+1, p.GetPageSize(), txListPageSize)
					}
				}
			})
		}
	}
}

func TestBlockLists_RowCap(t *testing.T) {
	for _, kind := range blockListKinds {
		t.Run(kind.name+"/at the cap", func(t *testing.T) {
			fake := txListFake{n: MaxTxListRows, block: 500, clamp: 100}
			got, err := kind.read(context.Background(), &Backend{client: &fake}, fake.block)
			if err != nil || len(got) != MaxTxListRows {
				t.Fatalf("read %d rows, err %v; want %d rows", len(got), err, MaxTxListRows)
			}
		})
		for name, fake := range map[string]txListFake{
			"paged":              {n: MaxTxListRows + 1, block: 500, clamp: 100},
			"indexer before #93": {n: MaxTxListRows + 1, block: 500, clamp: 100, unpaged: true},
		} {
			t.Run(kind.name+"/over the cap/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake}, fake.block)
				if !errors.Is(err, ErrTxListTooLarge) {
					t.Fatalf("err = %v, want ErrTxListTooLarge", err)
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows with the error, want none", len(got))
				}
			})
		}
	}
}

// A block below the retention floor, or one pruned while it is read, has an
// empty list: never part of one, and not an error.
func TestBlockLists_HistoryPruned(t *testing.T) {
	for _, kind := range blockListKinds {
		for name, fake := range map[string]txListFake{
			"block below the floor": {n: 130, block: 500, clamp: 100, floor: 1000},
			"pruned between pages":  {n: 130, block: 1500, clamp: 100, pruneAt: 2, pruneFloor: 1501},
		} {
			t.Run(kind.name+"/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake}, fake.block)
				if err != nil {
					t.Fatalf("pruned history must not be an error, got %v", err)
				}
				if len(got) != 0 {
					t.Fatalf("read %d rows, want none", len(got))
				}
			})
		}
	}
}

// A block list that changes while it is read fails instead of returning part
// of it: rows removed by a reorg after the first page (whether or not the
// indexer prunes history), or the block re-included with another timestamp.
func TestBlockLists_ChangedBetweenPages(t *testing.T) {
	for _, kind := range blockListKinds {
		for name, fake := range map[string]txListFake{
			"rows gone after the first page":                 {n: 130, block: 1500, clamp: 100, reorgAt: 2},
			"rows gone after the first page, pruned indexer": {n: 130, block: 1500, clamp: 100, floor: 1000, reorgAt: 2},
			"block re-included at the same height":           {n: 300, block: 1500, clamp: 100, reincludeAt: 2},
			"repeated cursor":                                {n: 300, block: 1500, clamp: 100, repeatCursor: true},
			"empty page with token":                          {n: 300, block: 1500, clamp: 100, emptyWithToken: true},
		} {
			t.Run(kind.name+"/"+name, func(t *testing.T) {
				got, err := kind.read(context.Background(), &Backend{client: &fake}, fake.block)
				if err == nil {
					t.Fatalf("no error; read %d rows", len(got))
				}
				if len(got) != 0 {
					t.Fatalf("returned %d rows with the error, want none", len(got))
				}
			})
		}
	}
}

// The indexer sends no total_count with transaction lists, so a block read in
// more than one page is checked against the block itself once the walk ends.
// A block read in one page is a single snapshot and needs no check.
func TestGetTransactionsByBlock_ChecksTheBlockAfterAWalk(t *testing.T) {
	ctx := context.Background()
	t.Run("one page: no block read", func(t *testing.T) {
		fake := txListFake{n: 100, block: 1500, clamp: 100}
		if _, err := (&Backend{client: &fake}).GetTransactionsByBlock(ctx, fake.block); err != nil {
			t.Fatal(err)
		}
		if fake.blockCalls != 0 {
			t.Fatalf("read the block %d times, want 0", fake.blockCalls)
		}
	})
	t.Run("several pages: the block is read once", func(t *testing.T) {
		fake := txListFake{n: 130, block: 1500, clamp: 100}
		rows, err := (&Backend{client: &fake}).GetTransactionsByBlock(ctx, fake.block)
		if err != nil || len(rows) != 130 {
			t.Fatalf("read %d rows, err %v; want 130", len(rows), err)
		}
		if fake.blockCalls != 1 {
			t.Fatalf("read the block %d times, want 1", fake.blockCalls)
		}
	})
	for name, fake := range map[string]txListFake{
		"block gone after the walk":     {n: 130, block: 1500, clamp: 100, blockGone: true},
		"block replaced after the walk": {n: 130, block: 1500, clamp: 100, blockRetimed: true},
		"block read fails":              {n: 130, block: 1500, clamp: 100, blockErr: status.Error(codes.Unavailable, "down")},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := (&Backend{client: &fake}).GetTransactionsByBlock(ctx, fake.block)
			if err == nil || len(rows) != 0 {
				t.Fatalf("read %d rows, err %v; want an error and no rows", len(rows), err)
			}
		})
	}
	t.Run("block pruned after the walk", func(t *testing.T) {
		fake := txListFake{n: 130, block: 1500, clamp: 100, blockErr: historyPrunedErr(1501)}
		rows, err := (&Backend{client: &fake}).GetTransactionsByBlock(ctx, fake.block)
		if err != nil || len(rows) != 0 {
			t.Fatalf("read %d rows, err %v; want an empty list", len(rows), err)
		}
	})
}

// A block over the row cap counts 0 visible transactions instead of failing:
// the block pages fail safe to 0 for a count they cannot establish, and the
// blocks list must not fail for one oversized block. Other errors still fail.
func TestGetBlockTransactionCountFiltered_OverCapCountsZero(t *testing.T) {
	filter := &explorer.VisibilityFilter{AllPrivate: true, VisibleAddresses: []string{txListSender}}
	ctx := context.Background()
	fake := txListFake{n: MaxTxListRows + 1, block: 500, clamp: 100}
	n, err := (&Backend{client: &fake}).GetBlockTransactionCountFiltered(ctx, fake.block, filter)
	if err != nil || n != 0 {
		t.Fatalf("count %d, err %v; want 0 and no error", n, err)
	}
	under := txListFake{n: 130, block: 500, clamp: 100}
	if n, err := (&Backend{client: &under}).GetBlockTransactionCountFiltered(ctx, under.block, filter); err != nil || n != 130 {
		t.Fatalf("count %d, err %v; want all 130 visible transactions of the block", n, err)
	}
	failing := txListFake{n: 130, block: 500, clamp: 100, failAt: 1, failErr: status.Error(codes.Unavailable, "down")}
	if _, err := (&Backend{client: &failing}).GetBlockTransactionCountFiltered(ctx, failing.block, filter); err == nil {
		t.Fatal("an indexer failure must still fail the count")
	}
}
