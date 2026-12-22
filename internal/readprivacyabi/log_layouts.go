package readprivacyabi

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
)

// LogEventInputs returns the non-indexed inputs, in declaration order, of the
// event in contractABI whose topic is topic0, or nil when the ABI does not
// parse or declares no such event.
func LogEventInputs(contractABI json.RawMessage, topic0 *string) abi.Arguments {
	if len(contractABI) == 0 || topic0 == nil || *topic0 == "" {
		return nil
	}
	topic := strings.ToLower(*topic0)
	for _, event := range logABIEvents(contractABI) {
		if event.ID.Hex() == topic {
			return event.Inputs.NonIndexed()
		}
	}
	return nil
}

func logABIEvents(contractABI json.RawMessage) map[string]abi.Event {
	parsed, err := abi.JSON(bytes.NewReader(contractABI))
	if err != nil {
		return nil
	}
	return parsed.Events
}

type eventLayout struct {
	inputs    abi.Arguments
	ambiguous bool
}

// LogEventLayouts lives for one redaction call and parses each contract ABI once
// for all its logs. It stores ABI layout only; every log still goes through
// the viewer's current rules and visibility map. Not safe for concurrent use.
type LogEventLayouts map[string]map[string]eventLayout

// Inputs returns what LogEventInputs returns for the same arguments.
func (c LogEventLayouts) Inputs(contractABI json.RawMessage, topic0 *string) abi.Arguments {
	if len(contractABI) == 0 || topic0 == nil || *topic0 == "" {
		return nil
	}
	layouts, ok := c[string(contractABI)]
	if !ok {
		events := logABIEvents(contractABI)
		layouts = make(map[string]eventLayout, len(events))
		for _, event := range events {
			topic := event.ID.Hex()
			if _, duplicate := layouts[topic]; duplicate {
				layouts[topic] = eventLayout{ambiguous: true}
				continue
			}
			layouts[topic] = eventLayout{inputs: event.Inputs.NonIndexed()}
		}
		c[string(contractABI)] = layouts
	}
	layout := layouts[strings.ToLower(*topic0)]
	if layout.ambiguous {
		// A signature can be declared with different indexed layouts. Keep
		// the original first-match lookup for those declarations.
		return LogEventInputs(contractABI, topic0)
	}
	return layout.inputs
}
