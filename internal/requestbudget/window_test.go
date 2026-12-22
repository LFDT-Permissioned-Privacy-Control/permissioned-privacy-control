package requestbudget

import (
	"testing"
	"time"
)

func TestBudgetBoundsRequestsAndActiveKeys(t *testing.T) {
	w := New(2, 2, time.Second)
	now := time.Unix(100, 0)
	if !w.Allow("a", now) || !w.Allow("a", now) || w.Allow("a", now) {
		t.Fatal("request limit did not apply to the first peer")
	}
	if !w.Allow("b", now) || w.Allow("c", now) {
		t.Fatal("active key limit not enforced")
	}
	if !w.Allow("c", now.Add(time.Second)) {
		t.Fatal("expired keys blocked admission")
	}
}
