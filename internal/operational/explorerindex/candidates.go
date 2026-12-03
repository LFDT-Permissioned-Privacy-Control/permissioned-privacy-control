package explorerindex

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"
	pb "privacy-proxy/gen/go/chain_indexer/v2"
	q "privacy-proxy/internal/explorerquery"
)

// A candidate read serves one page of a network-wide transaction list from
// the rows the viewer will see, filtered before the page limit (REDACTION_SPEC
// §1 Layer 2a), instead of the newest unfiltered rows. The indexer streams of
// q.Candidates (parties, destinations, token-transfer filters that nominate a
// parent transaction, and shares) are merged newest first.
//
// A stream is complete above the block of its next unread key. Rows are taken
// only from blocks every unfinished stream has passed, so no candidate between
// two returned rows is skipped. The ordinary row policy still decides every
// returned row; a candidate is never a visibility decision.
const (
	maxCandidateListCalls = 24
	candidatePageSize     = 100
	candidateMaxParents   = 1024
	candidateBatch        = 256
	candidateDeadlineSlop = 750 * time.Millisecond
)

type candidateStream struct {
	tx      *pb.TransactionFilter
	tr      *pb.TransferFilter
	after   *pb.Key
	allowed map[string]bool
	started bool
	done    bool
	front   uint64
	rows    []q.Record
}

type candidateRow struct {
	hash  string
	block uint64
	tx    *q.Record
	child *q.Record
}

func (o *operation) candidates(ctx context.Context, v q.Query, chain *pb.PageInfo) (q.Data, error) {
	c := v.Candidates
	first := chain
	pin := func(p *pb.PageInfo) error {
		if p.HistoryFromBlock != first.HistoryFromBlock {
			return ErrConflict
		}
		return nil
	}
	after, e := keyWire(q.Transactions, v.After)
	if e != nil {
		return q.Data{}, e
	}
	streams := []*candidateStream{}
	if len(c.Parties) > 0 {
		streams = append(streams, &candidateStream{tx: &pb.TransactionFilter{AnyParty: queryAddressSet("", c.Parties)}, after: after})
	}
	if len(c.Destinations) > 0 {
		streams = append(streams, &candidateStream{tx: &pb.TransactionFilter{To: queryAddressSet("", c.Destinations)}, after: after})
	}
	transfers := make([]*pb.TransferFilter, 0, len(c.Transfers))
	for _, t := range c.Transfers {
		transfers = append(transfers, &pb.TransferFilter{AnyParty: candidateSet(t.AnyParty), From: candidateSet(t.From), To: candidateSet(t.To), Tokens: candidateSet(t.Tokens)})
	}
	for _, f := range transfers {
		x := &candidateStream{tr: proto.Clone(f).(*pb.TransferFilter)}
		if v.After != nil {
			if v.After.Block == 0 {
				x.done = true
			} else {
				to := v.After.Block - 1
				x.tr.BlockRange = &pb.BlockRange{ToBlock: &to}
			}
		}
		streams = append(streams, x)
	}
	if len(c.Shares) > 0 {
		set, allowed := &pb.HashSet{}, map[string]bool{}
		for _, h := range c.Shares {
			b, e := unhex(h, 32)
			if e != nil {
				return q.Data{}, ErrInvalid
			}
			set.Hashes = append(set.Hashes, b)
			allowed[h] = true
		}
		streams = append(streams, &candidateStream{tx: &pb.TransactionFilter{TransactionHashes: set}, after: after, allowed: allowed})
	}
	// Transfers in the cursor's own block nominate parents on either side of
	// the cursor. Resolve them once and keep only parents strictly below it.
	calls := 0
	var below []q.Record
	if v.After != nil && len(transfers) > 0 {
		b := v.After.Block
		nominated := []q.Record{}
		for _, f := range transfers {
			in := &candidateStream{tr: proto.Clone(f).(*pb.TransferFilter)}
			in.tr.BlockRange = &pb.BlockRange{FromBlock: &b, ToBlock: &b}
			for !in.done {
				if calls >= maxCandidateListCalls {
					return q.Data{}, ErrTooBroad
				}
				if e = o.candidatePage(ctx, in, pin); e != nil {
					return q.Data{}, e
				}
				calls++
			}
			nominated = append(nominated, in.rows...)
		}
		bundle, e := o.candidateBundles(ctx, nominated)
		if e != nil {
			return q.Data{}, e
		}
		for _, r := range bundle {
			if r.Family == q.Transactions && positionBefore(r.Position, *v.After) {
				below = append(below, r)
			}
		}
	}
	deadline, _ := o.fence.Original()
	for _, s := range streams {
		if !s.done {
			if e = o.candidatePage(ctx, s, pin); e != nil {
				return q.Data{}, e
			}
			calls++
		}
	}
	var region map[string]*candidateRow
	var floor uint64
	var bounded bool
	for {
		floor, bounded = candidateFloor(streams)
		region = candidateRegion(streams, below, floor, bounded)
		if !bounded || len(region) >= c.Rows || calls >= maxCandidateListCalls || time.Until(deadline) < candidateDeadlineSlop {
			break
		}
		for _, s := range streams {
			if !s.done && s.front == floor && calls < maxCandidateListCalls {
				if e = o.candidatePage(ctx, s, pin); e != nil {
					return q.Data{}, e
				}
				calls++
			}
		}
	}
	if bounded && len(region) == 0 {
		// No candidate row within the read budget. Never emit a raw scan
		// position as a continuation.
		return q.Data{}, ErrTooBroad
	}
	selected, cut, e := selectCandidateBlocks(region, c.Rows)
	if e != nil {
		return q.Data{}, e
	}
	nominations := make([]q.Record, 0, len(selected))
	for _, r := range selected {
		if r.tx != nil {
			nominations = append(nominations, *r.tx)
		} else {
			nominations = append(nominations, *r.child)
		}
	}
	bundle, e := o.candidateBundles(ctx, nominations)
	if e != nil {
		return q.Data{}, e
	}
	parents := map[string]q.Record{}
	for _, r := range bundle {
		if r.Family == q.Transactions {
			parents[recordHash(r)] = r
		}
	}
	rows := make([]q.Record, 0, len(selected))
	for _, r := range selected {
		row := r.tx
		if row == nil {
			p, ok := parents[r.hash]
			if !ok || p.Position.Block != r.block {
				return q.Data{}, ErrUnavailable
			}
			row = &p
		}
		if v.After != nil && !positionBefore(row.Position, *v.After) {
			return q.Data{}, ErrUnavailable
		}
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool { return positionBefore(rows[j].Position, rows[i].Position) })
	truncated := len(rows) > c.Rows
	if truncated {
		rows = rows[:c.Rows]
	}
	d, e := pageData(first, q.Transactions)
	if e != nil {
		return q.Data{}, e
	}
	d.Rows, d.Context, d.Next = rows, bundle, nil
	d.Exhausted = !bounded && !cut && !truncated
	if !d.Exhausted {
		if len(rows) == 0 {
			return q.Data{}, ErrUnavailable
		}
		p := rows[len(rows)-1].Position
		d.Next = &p
		d.EndedAt = pb.EndedAt_ENDED_AT_UNSPECIFIED.String()
	}
	return d, nil
}

// candidateBundles reads the parent bundles of nominated rows in producer-sized
// batches. A transfer-only nomination still needs its parent's transfers, so
// the parent-only fallback always pages them.
func (o *operation) candidateBundles(ctx context.Context, rows []q.Record) ([]q.Record, error) {
	out := []q.Record{}
	chunk, hashes := []q.Record{}, map[string]bool{}
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		bundle, e := o.contextFor(ctx, chunk, true)
		if e != nil {
			return e
		}
		out = append(out, bundle...)
		chunk, hashes = []q.Record{}, map[string]bool{}
		return nil
	}
	for _, r := range rows {
		h := recordHash(r)
		if !hashes[h] && len(hashes) == candidateBatch {
			if e := flush(); e != nil {
				return nil, e
			}
		}
		hashes[h] = true
		chunk = append(chunk, r)
	}
	if e := flush(); e != nil {
		return nil, e
	}
	return out, nil
}

func candidateSet(addresses []string) *pb.AddressSet {
	if len(addresses) == 0 {
		return nil
	}
	return queryAddressSet("", addresses)
}

// candidatePage reads one page of a stream at the pinned read context and
// applies the same page, snapshot-range and budget checks as an ordinary list.
func (o *operation) candidatePage(ctx context.Context, s *candidateStream, pin func(*pb.PageInfo) error) error {
	page := &pb.PageRequest{PageSize: candidatePageSize, StartAfter: s.after}
	var info *pb.PageInfo
	var found []q.Record
	add := func(r q.Record, e error) error {
		if e != nil {
			return e
		}
		if e = o.chargeRows(1); e != nil {
			return e
		}
		if e = o.retain(len(r.JSON) + len(r.Key) + 256); e != nil {
			return e
		}
		found = append(found, r)
		return nil
	}
	family := q.Transactions
	if s.tx != nil {
		req := &pb.ListTransactionsRequest{Read: clonedRead(o.read), Page: page, Filter: s.tx}
		reply, e := o.call(ctx, req, func(c context.Context) (proto.Message, error) { return o.owner.client.ListTransactions(c, req) })
		if e != nil {
			return rpcError(e)
		}
		x := reply.(*pb.ListTransactionsResponse)
		info = x.Page
		for _, t := range x.Transactions {
			if e = add(txRecord(t)); e != nil {
				return e
			}
		}
	} else {
		family = q.Transfers
		req := &pb.ListTokenTransfersRequest{Read: clonedRead(o.read), Page: page, Filter: s.tr}
		reply, e := o.call(ctx, req, func(c context.Context) (proto.Message, error) { return o.owner.client.ListTokenTransfers(c, req) })
		if e != nil {
			return rpcError(e)
		}
		x := reply.(*pb.ListTokenTransfersResponse)
		info = x.Page
		for _, t := range x.Transfers {
			if e = add(transferRecord(t)); e != nil {
				return e
			}
		}
	}
	if e := o.page(info, pb.Consistency_CONSISTENCY_SNAPSHOT); e != nil {
		return e
	}
	if e := pin(info); e != nil {
		return e
	}
	if len(found) > candidatePageSize {
		return ErrUnavailable
	}
	for _, r := range found {
		if r.Position.Block > info.ReadAt.BlockNumber || r.Source != "NODE" && r.Position.Block < max(info.RunFloorBlock, info.HistoryFromBlock) {
			return ErrUnavailable
		}
		// A producer that ignored the hash set must not widen the candidates.
		if s.allowed != nil && !s.allowed[recordHash(r)] {
			return ErrUnavailable
		}
	}
	s.started = true
	s.rows = append(s.rows, found...)
	if info.NextStartAfter == nil {
		s.done = true
		return nil
	}
	next, e := keyRead(family, info.NextStartAfter)
	if e != nil {
		return e
	}
	if s.after != nil && proto.Equal(s.after, info.NextStartAfter) {
		return ErrUnavailable
	}
	s.after = proto.Clone(info.NextStartAfter).(*pb.Key)
	s.front = next.Block
	return nil
}

// candidateFloor is the highest block an unfinished stream may still return.
// Rows strictly above it are complete. bounded is false when every stream is
// finished.
func candidateFloor(streams []*candidateStream) (uint64, bool) {
	var floor uint64
	bounded := false
	for _, s := range streams {
		if !s.done && (!bounded || s.front > floor) {
			floor, bounded = s.front, true
		}
	}
	return floor, bounded
}

func candidateRegion(streams []*candidateStream, below []q.Record, floor uint64, bounded bool) map[string]*candidateRow {
	region := map[string]*candidateRow{}
	consider := func(r q.Record) {
		if bounded && r.Position.Block <= floor {
			return
		}
		h := recordHash(r)
		c, ok := region[h]
		if !ok {
			c = &candidateRow{hash: h, block: r.Position.Block}
			region[h] = c
		}
		v := r
		if r.Family == q.Transactions {
			c.tx = &v
		} else if c.child == nil {
			c.child = &v
		}
	}
	for _, s := range streams {
		for _, r := range s.rows {
			consider(r)
		}
	}
	for _, r := range below {
		consider(r)
	}
	return region
}

// selectCandidateBlocks keeps whole blocks, newest first, until at least rows
// candidates are kept, within the parent lookup bound. Whole blocks keep the
// order within a block exact once parent positions are known. cut reports
// that candidates were left for a later page.
func selectCandidateBlocks(region map[string]*candidateRow, rows int) ([]*candidateRow, bool, error) {
	byBlock := map[uint64][]*candidateRow{}
	blocks := []uint64{}
	for _, r := range region {
		if _, ok := byBlock[r.block]; !ok {
			blocks = append(blocks, r.block)
		}
		byBlock[r.block] = append(byBlock[r.block], r)
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i] > blocks[j] })
	out := []*candidateRow{}
	for _, b := range blocks {
		if len(out) >= rows {
			break
		}
		if len(out)+len(byBlock[b]) > candidateMaxParents {
			if len(out) == 0 {
				return nil, false, ErrTooBroad
			}
			break
		}
		out = append(out, byBlock[b]...)
	}
	return out, len(out) < len(region), nil
}

func positionBefore(a, b q.Position) bool {
	if a.Block != b.Block {
		return a.Block < b.Block
	}
	if a.Index != b.Index {
		return a.Index < b.Index
	}
	return a.Hash < b.Hash
}

func recordHash(r q.Record) string {
	var f map[string]json.RawMessage
	if json.Unmarshal(r.JSON, &f) != nil {
		return ""
	}
	key := "tx_hash"
	if r.Family == q.Transactions {
		key = "hash"
	}
	var h string
	_ = json.Unmarshal(f[key], &h)
	return h
}
