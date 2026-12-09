package v2server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"privacy-proxy/internal/activitylog"
	"privacy-proxy/internal/audit"
)

type recordingNotifier struct {
	mu       sync.Mutex
	results  []audit.Result
	notified chan struct{}
}

func newRecordingNotifier() *recordingNotifier {
	return &recordingNotifier{notified: make(chan struct{}, 8)}
}
func (r *recordingNotifier) Notify(_ context.Context, result *audit.Result) {
	r.mu.Lock()
	r.results = append(r.results, *result)
	r.mu.Unlock()
	r.notified <- struct{}{}
}
func (r *recordingNotifier) snapshot() []audit.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Result(nil), r.results...)
}

// runSchedule starts the scheduler and returns a stop function that waits for
// it to exit.
func runSchedule(t *testing.T, verify func(context.Context) error, interval time.Duration, notifier audit.Notifier) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		verifyActivityOnSchedule(ctx, verify, interval, notifier)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("scheduler did not stop")
		}
	}
}

func TestActivityVerificationMatchesTheLegacyCadence(t *testing.T) {
	if activityVerifyInterval != 15*time.Minute {
		t.Fatalf("interval = %s, want the legacy audit cadence of 15m", activityVerifyInterval)
	}
}

// The first pass must not wait for the interval: an instance that restarts
// more often than the interval would otherwise never verify. A chain that does
// not verify alerts with the offending row and reason.
func TestActivityVerificationRunsAtStartAndAlertsOnTampering(t *testing.T) {
	notifier := newRecordingNotifier()
	violation := &activitylog.ChainViolation{Chain: "ops_activity", Reason: activitylog.ViolationHashMismatch, RowID: 42, Scanned: 41}
	stop := runSchedule(t, func(context.Context) error { return violation }, time.Hour, notifier)
	select {
	case <-notifier.notified:
	case <-time.After(5 * time.Second):
		t.Fatal("no alert before the first interval elapsed")
	}
	stop()
	got := notifier.snapshot()
	if len(got) != 1 {
		t.Fatalf("alerts = %d, want 1", len(got))
	}
	r := got[0]
	if r.OK || r.Chain != "ops_activity" || r.FirstMismatchReason != activitylog.ViolationHashMismatch || r.FirstMismatchID != 42 || r.ScannedRows != 41 || r.FinishedAt.IsZero() {
		t.Fatalf("alert = %+v", r)
	}
}

// A database that cannot be read is not evidence of tampering: it is logged,
// but it must not page the tamper channel. Tested on the report step directly
// so the assertion cannot pass by stopping the scheduler before it reports.
func TestActivityVerificationAlertsOnlyOnChainViolations(t *testing.T) {
	notifier := newRecordingNotifier()
	for _, err := range []error{nil, activitylog.ErrUnavailable, errors.Join(activitylog.ErrUnavailable, context.DeadlineExceeded), activitylog.ErrTooBroad} {
		reportActivityVerification(t.Context(), err, notifier)
	}
	if got := notifier.snapshot(); len(got) != 0 {
		t.Fatalf("a non-tamper outcome raised a tamper alert: %+v", got)
	}
	reportActivityVerification(t.Context(), &activitylog.ChainViolation{Chain: "ops_activity", Reason: activitylog.ViolationHeadMismatch}, notifier)
	if got := notifier.snapshot(); len(got) != 1 || got[0].FirstMismatchReason != activitylog.ViolationHeadMismatch {
		t.Fatalf("violation alerts = %+v", got)
	}
	reportActivityVerification(t.Context(), &activitylog.ChainViolation{Reason: activitylog.ViolationHashMismatch}, nil)
}

func TestActivityVerificationRepeatsOnTheInterval(t *testing.T) {
	called := make(chan struct{}, 16)
	verify := func(context.Context) error {
		select {
		case called <- struct{}{}:
		default:
		}
		return nil
	}
	stop := runSchedule(t, verify, 5*time.Millisecond, nil)
	defer stop()
	for i := 0; i < 3; i++ {
		select {
		case <-called:
		case <-time.After(5 * time.Second):
			t.Fatalf("pass %d did not run", i+1)
		}
	}
}

func TestActivityTamperWebhookIsOptionalAndGuarded(t *testing.T) {
	if n, err := activityTamperNotifier(""); err != nil || n != nil {
		t.Fatalf("unset webhook: %v %v", n, err)
	}
	for name, ref := range map[string]string{"invalid env name": "lower-case", "unset env": "OPS_TEST_TAMPER_WEBHOOK_UNSET"} {
		if _, err := activityTamperNotifier(ref); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, url := range map[string]string{"cleartext": "http://alerts.example.com/hook", "loopback": "https://127.0.0.1/hook", "private": "https://10.0.0.5/hook"} {
		t.Setenv("OPS_TEST_TAMPER_WEBHOOK", url)
		if _, err := activityTamperNotifier("OPS_TEST_TAMPER_WEBHOOK"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s webhook accepted: %v", name, err)
		}
	}
	t.Setenv("OPS_TEST_TAMPER_WEBHOOK", "https://alerts.example.com/hook")
	if n, err := activityTamperNotifier("OPS_TEST_TAMPER_WEBHOOK"); err != nil || n == nil {
		t.Fatalf("valid webhook: %v %v", n, err)
	}
}
