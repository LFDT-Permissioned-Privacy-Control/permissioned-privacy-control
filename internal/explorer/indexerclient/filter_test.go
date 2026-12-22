package indexerclient

import (
	"testing"

	"privacy-proxy/internal/explorer"
)

func ptr(s string) *string { return &s }

func TestMatchesFilter(t *testing.T) {
	visible := []string{"0xccc"}
	visibleHashes := []string{"0xspecial"}

	tests := []struct {
		name   string
		tx     *explorer.Transaction
		filter *explorer.VisibilityFilter
		want   bool
	}{
		{
			name:   "nil filter passes",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xaaa", To: ptr("0xbbb")},
			filter: nil,
			want:   true,
		},
		{
			name:   "zero-value filter is an empty allowlist → fail closed",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xccc", To: ptr("0xccc")},
			filter: &explorer.VisibilityFilter{},
			want:   false,
		},
		{
			name:   "participant in allowlist → included",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xaaa", To: ptr("0xccc")},
			filter: &explorer.VisibilityFilter{VisibleAddresses: visible},
			want:   true,
		},
		{
			name:   "no participant in allowlist → excluded",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xaaa", To: ptr("0xbbb")},
			filter: &explorer.VisibilityFilter{VisibleAddresses: visible},
			want:   false,
		},
		{
			name:   "contract creation from an allowed sender → included",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xccc", To: nil},
			filter: &explorer.VisibilityFilter{VisibleAddresses: visible},
			want:   true,
		},
		{
			name:   "contract creation from another sender → excluded",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xaaa", To: nil},
			filter: &explorer.VisibilityFilter{VisibleAddresses: visible},
			want:   false,
		},
		{
			name:   "visibleTxHashes overrides empty allowlist",
			tx:     &explorer.Transaction{Hash: "0xspecial", From: "0xaaa", To: ptr("0xbbb")},
			filter: &explorer.VisibilityFilter{VisibleTxHashes: visibleHashes},
			want:   true,
		},
		{
			name:   "case insensitive address match",
			tx:     &explorer.Transaction{Hash: "0x1", From: "0xCCC", To: ptr("0xBBB")},
			filter: &explorer.VisibilityFilter{VisibleAddresses: visible}, // already lowercase
			want:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchesFilter(tt.tx, tt.filter)
			if got != tt.want {
				t.Errorf("matchesFilter() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterTxs(t *testing.T) {
	txs := []explorer.Transaction{
		{Hash: "0x1", From: "0xaaa", To: ptr("0xbbb")}, // excluded
		{Hash: "0x2", From: "0xccc", To: ptr("0xaaa")}, // included
		{Hash: "0x3", From: "0xaaa", To: ptr("0xaaa")}, // excluded
	}
	filter := &explorer.VisibilityFilter{VisibleAddresses: []string{"0xccc"}}
	got := filterTxs(txs, filter)
	if len(got) != 1 || got[0].Hash != "0x2" {
		t.Errorf("filterTxs() = %+v, want 1 element with hash=0x2", got)
	}
}

func TestOverfetchLimit(t *testing.T) {
	cases := []struct {
		want, expected int
	}{
		{25, 50},   // multiplier
		{100, 200}, // still under cap
		{200, 200}, // capped
		{500, 200}, // capped
		{0, 0},     // preserves 0
	}
	for _, c := range cases {
		got := overfetchLimit(c.want)
		if got != c.expected {
			t.Errorf("overfetchLimit(%d) = %d, want %d", c.want, got, c.expected)
		}
	}
}
