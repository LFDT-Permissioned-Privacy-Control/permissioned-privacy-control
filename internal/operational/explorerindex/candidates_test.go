package explorerindex

import (
	"encoding/json"
	"fmt"
	"testing"

	q "privacy-proxy/internal/explorerquery"
)

func candidateTx(block uint64, index uint32, hash string) q.Record {
	raw, _ := json.Marshal(map[string]any{"hash": hash})
	return q.Record{Family: q.Transactions, Key: hash, JSON: raw, Position: q.Position{Block: block, Index: index, Hash: hash}}
}

func candidateTransfer(block uint64, log uint32, parent string) q.Record {
	raw, _ := json.Marshal(map[string]any{"tx_hash": parent})
	return q.Record{Family: q.Transfers, Key: fmt.Sprint(block, log), JSON: raw, Position: q.Position{Block: block, Index: log}}
}

func TestCandidateFloorIsTheSlowestUnfinishedStream(t *testing.T) {
	streams := []*candidateStream{{front: 90}, {front: 70}, {done: true, front: 99}}
	if floor, bounded := candidateFloor(streams); !bounded || floor != 90 {
		t.Fatal("rows at or below the highest unfinished frontier are incomplete", floor, bounded)
	}
	if _, bounded := candidateFloor([]*candidateStream{{done: true}}); bounded {
		t.Fatal("finished streams bound nothing")
	}
}

func TestCandidateRegionKeepsOnlyCompleteBlocksAndMergesNominations(t *testing.T) {
	tx := &candidateStream{rows: []q.Record{candidateTx(95, 1, "0xa"), candidateTx(90, 0, "0xb")}}
	tr := &candidateStream{rows: []q.Record{candidateTransfer(95, 7, "0xa"), candidateTransfer(93, 2, "0xc"), candidateTransfer(93, 3, "0xc")}}
	region := candidateRegion([]*candidateStream{tx, tr}, nil, 90, true)
	if len(region) != 2 || region["0xb"] != nil {
		t.Fatal("block 90 is not complete yet and must wait", region)
	}
	if region["0xa"].tx == nil || region["0xc"].tx != nil || region["0xc"].child == nil || region["0xc"].block != 93 {
		t.Fatal("a transaction row wins over its transfer nomination; a transfer-only parent keeps its nomination", region)
	}
	if all := candidateRegion([]*candidateStream{tx, tr}, nil, 0, false); len(all) != 3 {
		t.Fatal("finished streams release every candidate", all)
	}
}

func TestSelectCandidateBlocksKeepsWholeBlocksNewestFirst(t *testing.T) {
	region := map[string]*candidateRow{}
	for i, b := range []uint64{10, 10, 9, 8, 8, 8} {
		h := fmt.Sprintf("0x%d", i)
		region[h] = &candidateRow{hash: h, block: b}
	}
	selected, cut, e := selectCandidateBlocks(region, 3)
	if e != nil || len(selected) != 3 || !cut {
		t.Fatal("blocks 10 and 9 fill three rows; block 8 waits", len(selected), cut, e)
	}
	for _, r := range selected {
		if r.block == 8 {
			t.Fatal("a later block was taken before the page was full")
		}
	}
	if selected, cut, _ := selectCandidateBlocks(region, 100); len(selected) != 6 || cut {
		t.Fatal("everything fits", len(selected), cut)
	}
	huge := map[string]*candidateRow{}
	for i := 0; i <= candidateMaxParents; i++ {
		h := fmt.Sprintf("0x%x", i)
		huge[h] = &candidateRow{hash: h, block: 5}
	}
	if _, _, e := selectCandidateBlocks(huge, 10); e != ErrTooBroad {
		t.Fatal("one block over the parent bound cannot be split", e)
	}
}

func TestPositionBeforeOrdersByBlockIndexHash(t *testing.T) {
	for _, c := range []struct {
		a, b q.Position
		want bool
	}{
		{q.Position{Block: 1, Index: 9}, q.Position{Block: 2}, true},
		{q.Position{Block: 2, Index: 1}, q.Position{Block: 2, Index: 2}, true},
		{q.Position{Block: 2, Index: 2, Hash: "0x1"}, q.Position{Block: 2, Index: 2, Hash: "0x2"}, true},
		{q.Position{Block: 2, Index: 2, Hash: "0x2"}, q.Position{Block: 2, Index: 2, Hash: "0x2"}, false},
		{q.Position{Block: 3}, q.Position{Block: 2, Index: 9}, false},
	} {
		if positionBefore(c.a, c.b) != c.want {
			t.Fatal(c.a, c.b)
		}
	}
}
