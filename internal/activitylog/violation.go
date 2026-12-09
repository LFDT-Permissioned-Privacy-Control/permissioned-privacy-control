package activitylog

import "fmt"

// ErrTampered reports retained activity that was read successfully but does
// not verify against its hash chain or retained head. It wraps ErrUnavailable,
// so every caller that fails closed on unavailability keeps doing so; only the
// integrity check needs to tell the two apart.
var ErrTampered = fmt.Errorf("%w: retained chain does not verify", ErrUnavailable)

// Chain violation reasons. ViolationHashMismatch matches the legacy audit
// verifier's reason so alert consumers see one vocabulary.
const (
	// The stored hash differs from the hash recomputed over the row.
	ViolationHashMismatch = "hash_mismatch"
	// The stored columns contradict the canonical envelope or are malformed.
	ViolationMalformedRow = "malformed_row"
	// The row does not belong to a registered run, or is out of chain order.
	ViolationUnregisteredRow = "unregistered_row"
	// Rows are missing or added relative to the retained head and counters.
	ViolationHeadMismatch = "head_mismatch"
)

// ChainViolation names the first retained row, or the head, that failed
// verification. RowID is zero when the mismatch is in the retained head.
type ChainViolation struct {
	Chain   string
	Reason  string
	RowID   int64
	Scanned int64
}

func (v *ChainViolation) Error() string { return "activity chain violation: " + v.Reason }
func (v *ChainViolation) Unwrap() error { return ErrTampered }
