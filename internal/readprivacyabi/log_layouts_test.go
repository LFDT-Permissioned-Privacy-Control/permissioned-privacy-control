package readprivacyabi

import (
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestLogEventLayoutsSeparateLayouts(t *testing.T) {
	const nonIndexed = `{"type":"event","name":"Event","inputs":[{"name":"owner","type":"address","indexed":false}]}`
	const indexed = `{"type":"event","name":"Event","inputs":[{"name":"owner","type":"address","indexed":true}]}`
	topic := strings.ToUpper(crypto.Keccak256Hash([]byte("Event(address)")).Hex())
	cache := make(LogEventLayouts)
	if inputs := cache.Inputs([]byte("["+nonIndexed+"]"), &topic); len(inputs) != 1 {
		t.Fatalf("expected one non-indexed input, got %v", inputs)
	}
	if inputs := cache.Inputs([]byte("["+indexed+"]"), &topic); len(inputs) != 0 {
		t.Fatalf("expected the indexed layout to have no data inputs, got %v", inputs)
	}
	if len(cache) != 2 {
		t.Fatalf("expected two cached layouts, got %d", len(cache))
	}
	ambiguousABI := "[" + nonIndexed + "," + indexed + "]"
	cache.Inputs([]byte(ambiguousABI), &topic)
	if layout := cache[ambiguousABI][strings.ToLower(topic)]; !layout.ambiguous || len(layout.inputs) != 0 {
		t.Fatal("an arbitrary layout was cached for an ambiguous signature")
	}
	unknownTopic := crypto.Keccak256Hash([]byte("Unknown(address)")).Hex()
	if inputs := cache.Inputs([]byte(ambiguousABI), &unknownTopic); len(inputs) != 0 || len(cache[ambiguousABI]) != 1 {
		t.Fatal("an unknown topic affected the cached layouts")
	}
}

// The cache must answer exactly as the uncached lookup for every log.
func TestLogEventLayoutsMatchUncachedLookup(t *testing.T) {
	const contract = `[{"type":"event","name":"Transfer","inputs":[{"name":"from","type":"address","indexed":true},{"name":"to","type":"address","indexed":true},{"name":"value","type":"uint256","indexed":false}]},{"type":"event","name":"Note","inputs":[{"name":"who","type":"address","indexed":false},{"name":"memo","type":"string","indexed":false}]}]`
	cache := make(LogEventLayouts)
	for _, sig := range []string{"Transfer(address,address,uint256)", "Note(address,string)", "Missing()"} {
		topic := crypto.Keccak256Hash([]byte(sig)).Hex()
		want := LogEventInputs([]byte(contract), &topic)
		got := cache.Inputs([]byte(contract), &topic)
		if len(got) != len(want) {
			t.Fatalf("%s: cached %d inputs, uncached %d", sig, len(got), len(want))
		}
		for i := range want {
			if got[i].Name != want[i].Name || got[i].Type.String() != want[i].Type.String() {
				t.Fatalf("%s: input %d differs", sig, i)
			}
		}
	}
	empty := ""
	if cache.Inputs([]byte(contract), nil) != nil || cache.Inputs([]byte(contract), &empty) != nil || cache.Inputs(nil, &empty) != nil {
		t.Fatal("missing topic or ABI must have no inputs")
	}
}
