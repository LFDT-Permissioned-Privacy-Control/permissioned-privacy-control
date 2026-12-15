package indexerclient

import (
	"errors"
	"fmt"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	indexerv1 "privacy-proxy/gen/go/chain_indexer/v1"
)

// A transaction's logs, token transfers and internal transactions, and a
// block's transactions and internal transactions, are read whole. The indexer
// pages them (ops-indexer #93: 25 rows when no page is sent), so the client
// asks for full pages and follows next_cursor. It does not depend on the
// indexer answering an unpaged request with the complete list, and it still
// reads an indexer from before #93, which returns every row in one response
// without a cursor.

// txListPageSize is the page size requested for these lists: the
// indexer's page-size cap (MaxPageSize, default 100; ops-indexer docs/API.md).
// A server configured with a lower cap returns shorter pages, which the
// cursor walk follows all the same.
const txListPageSize = 100

// MaxTxListRows bounds the rows of one kind read for a single transaction or
// block: the bound ops-indexer's v2 API applies to each child list of a parent
// (20,000; ops-indexer docs/API-v2.md). Its v1 lists have no bound of their
// own. A longer list fails with ErrTxListTooLarge.
const MaxTxListRows = 20000

// ErrTxListTooLarge reports a list longer than MaxTxListRows. The read
// returns no rows with it: a partial list never reaches the redactor.
var ErrTxListTooLarge = fmt.Errorf("indexerclient: list exceeds %d rows", MaxTxListRows)

// errTxListCursor reports a page that did not advance: no rows but a cursor,
// or the cursor of the previous page again.
var errTxListCursor = errors.New("indexerclient: indexer returned a page cursor that does not advance")

// errTxListChanged reports a list that changed while its pages were read, as
// a reorg between two pages does: rows went missing or came back, came from
// another block, or the indexer's total_count changed.
var errTxListChanged = errors.New("indexerclient: list changed while it was read")

// historyPrunedReason is the ErrorInfo reason ops-indexer sets on the
// OutOfRange status of a read that reaches history it has pruned
// (PRUNE_RETAIN_BLOCKS; ops-indexer docs/API.md "History retention").
const historyPrunedReason = "HISTORY_PRUNED"

// isHistoryPruned reports whether err is the indexer's OutOfRange /
// HISTORY_PRUNED status. A bare OutOfRange counts too: the indexer sends one
// without details when it cannot attach them, and it uses OutOfRange for
// nothing else. An OutOfRange that names another reason does not.
func isHistoryPruned(err error) bool {
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.OutOfRange {
		return false
	}
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetReason() != historyPrunedReason {
			return false
		}
	}
	return true
}

// txListPage is one page of a transaction's list as the indexer returned it.
type txListPage[T any] struct {
	rows  []T
	next  string
	total int64 // the response's total_count: the transaction's row count, 0 if unknown
}

// txListBlock identifies the block a row was read from: its number and
// timestamp. All rows of one transaction or block share it; a block replaced
// at the same height after a reorg usually differs in the timestamp.
type txListBlock struct {
	number uint64
	time   int64
}

// collectTxList reads every page of one transaction's or block's list.
// blockOf returns the block a row was read from.
//
// The answer is the whole list, an empty list, or an error, never part of a
// list:
//   - The list ends when next_cursor is empty, or as soon as the rows read
//     reach total_count. Stopping there skips the terminal cursor a pruned
//     indexer puts on the last page of every list.
//   - HISTORY_PRUNED is the end of the history that can be read, not a
//     failure. On the first page it means the indexer holds no rows for the
//     transaction or block (the block is below the retention floor, or, on a
//     pruned indexer, a transaction has no rows of this kind). Later it means
//     the rows not yet read are gone. Either way the answer is an empty list,
//     as the SQL store gives for pruned history.
//   - A list longer than MaxTxListRows fails with ErrTxListTooLarge; a page
//     that does not advance fails; a list that changes between two pages
//     (more or fewer rows than total_count, rows from another block, a
//     changed total_count) fails.
func collectTxList[T any](fetch func(page *indexerv1.PageRequest) (txListPage[T], error), blockOf func(T) txListBlock) ([]T, error) {
	var out []T
	var total int64
	cursor := ""
	for {
		page, err := fetch(&indexerv1.PageRequest{PageSize: txListPageSize, Cursor: cursor})
		if err != nil {
			if isHistoryPruned(err) {
				return nil, nil
			}
			return nil, err
		}
		if cursor == "" {
			total = page.total
			if total > MaxTxListRows {
				return nil, ErrTxListTooLarge
			}
		} else if page.total != total {
			return nil, errTxListChanged
		}
		out = append(out, page.rows...)
		if len(out) > MaxTxListRows {
			return nil, ErrTxListTooLarge
		}
		if total > 0 && int64(len(out)) > total {
			return nil, errTxListChanged
		}
		if page.next == "" || (total > 0 && int64(len(out)) == total) {
			if total > 0 && int64(len(out)) != total {
				return nil, errTxListChanged
			}
			if !sameBlock(out, blockOf) {
				return nil, errTxListChanged
			}
			return out, nil
		}
		if len(page.rows) == 0 || page.next == cursor {
			return nil, errTxListCursor
		}
		cursor = page.next
	}
}

// sameBlock reports whether every row was read from one block, as the rows of
// one transaction or block are.
func sameBlock[T any](rows []T, blockOf func(T) txListBlock) bool {
	for _, r := range rows {
		if blockOf(r) != blockOf(rows[0]) {
			return false
		}
	}
	return true
}

func logBlock(l *indexerv1.Log) txListBlock {
	return txListBlock{number: l.GetBlockNumber(), time: l.GetBlockTimestamp().GetSeconds()}
}

func transferBlock(t *indexerv1.TokenTransfer) txListBlock {
	return txListBlock{number: t.GetBlockNumber(), time: t.GetBlockTimestamp().GetSeconds()}
}

func internalTxBlock(it *indexerv1.InternalTransaction) txListBlock {
	return txListBlock{number: it.GetBlockNumber(), time: it.GetBlockTimestamp().GetSeconds()}
}

func txBlock(t *indexerv1.Transaction) txListBlock {
	return txListBlock{number: t.GetBlockNumber(), time: t.GetBlockTimestamp().GetSeconds()}
}
