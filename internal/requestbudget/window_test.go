package requestbudget

import (
	"testing"
	"time"
)

func TestBudgetBoundsRequestsPerKey(t *testing.T) {
	w := New(2, 2, time.Second)
	now := time.Unix(100, 0)
	if !w.Allow("a", now) || !w.Allow("a", now) || w.Allow("a", now) {
		t.Fatal("request limit did not apply to the first peer")
	}
	if !w.Allow("b", now) || !w.Allow("b", now) || w.Allow("b", now) {
		t.Fatal("request limit did not apply to the second peer")
	}
	if !w.Allow("a", now.Add(time.Second)) {
		t.Fatal("an expired budget was not renewed")
	}
}

// A full key table does not lock new clients out: they share one overflow
// budget until older keys expire. Keys already in the table keep their own.
func TestFullKeyTableSendsNewKeysToASharedOverflowBudget(t *testing.T) {
	w := New(2, 2, time.Second)
	now := time.Unix(100, 0)
	if !w.Allow("a", now) || !w.Allow("b", now) {
		t.Fatal("table did not fill")
	}
	if !w.Allow("c", now) || !w.Allow("d", now) {
		t.Fatal("a full table refused new clients instead of sharing the overflow budget")
	}
	if w.Allow("e", now) || w.Allow("c", now) {
		t.Fatal("the overflow budget was not bounded")
	}
	if !w.Allow("a", now) || w.Allow("a", now) {
		t.Fatal("a key in the table lost its own budget")
	}
	if len(w.buckets) != 2 {
		t.Fatalf("overflow keys entered the table: %d keys", len(w.buckets))
	}
	later := now.Add(time.Second)
	if !w.Allow("c", later) || !w.Allow("e", later) {
		t.Fatal("expired keys blocked admission")
	}
}
