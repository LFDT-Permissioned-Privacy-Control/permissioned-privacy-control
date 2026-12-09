package activitysql_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	a "privacy-proxy/internal/activitylog"
	"privacy-proxy/internal/audit/buffer"
	s "privacy-proxy/internal/operational/activitysql"
)

// The scheduled verifier must tell a chain that does not verify apart from a
// database it could not read: only the first is a tamper alarm. Every tamper
// still satisfies errors.Is(err, ErrUnavailable), so fail-closed callers such
// as recovery keep refusing.
func TestRetainedChainVerificationSeparatesTamperingFromUnavailability(t *testing.T) {
	x := setupDatabase(t)
	ctx := t.Context()
	writer, err := s.OpenWriter(ctx, x.writer, x.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := s.OpenReader(ctx, x.reader, x.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	run, err := writer.StartRun(ctx, a.RunRequest{ProducerID: uuid.NewString(), RunID: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	const at = int64(1700000000000000)
	entries := []buffer.Entry{testEntry(t, run.Binding(), 1, at), testEntry(t, run.Binding(), 2, at+1), testEntry(t, run.Binding(), 3, at+2)}
	if err := run.SealBatch(ctx, entries); err != nil {
		t.Fatal(err)
	}
	if err := reader.VerifyRetainedChain(ctx); err != nil {
		t.Fatal("intact chain", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := reader.VerifyRetainedChain(cancelled); err == nil || errors.Is(err, a.ErrTampered) {
		t.Fatal("an unreadable database was reported as tampering", err)
	}

	var middle, tail int64
	var hash, method string
	if err := x.owner.QueryRow(ctx, `SELECT (array_agg(id ORDER BY id))[2], max(id) FROM public.access_logs WHERE activity_run_id IS NOT NULL`).Scan(&middle, &tail); err != nil {
		t.Fatal(err)
	}
	if err := x.owner.QueryRow(ctx, `SELECT entry_hash, method FROM public.access_logs WHERE id=$1`, middle).Scan(&hash, &method); err != nil {
		t.Fatal(err)
	}
	// A superuser bypasses the append-only triggers; that is the threat the
	// scheduled check exists to detect.
	if _, err := x.owner.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := x.owner.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	expectViolation := func(t *testing.T, reason string, row int64) {
		t.Helper()
		err := reader.VerifyRetainedChain(ctx)
		var violation *a.ChainViolation
		if !errors.As(err, &violation) || !errors.Is(err, a.ErrTampered) || !errors.Is(err, a.ErrUnavailable) {
			t.Fatalf("tampering not reported as a chain violation: %v", err)
		}
		if violation.Reason != reason || violation.RowID != row || violation.Chain == "" {
			t.Fatalf("violation = %+v, want reason %s at row %d", violation, reason, row)
		}
	}
	expectIntact := func(t *testing.T) {
		t.Helper()
		if err := reader.VerifyRetainedChain(ctx); err != nil {
			t.Fatal("restored chain", err)
		}
	}

	t.Run("rewritten hash", func(t *testing.T) {
		exec(t, `UPDATE public.access_logs SET entry_hash=$2 WHERE id=$1`, middle, strings.Repeat("ab", 32))
		expectViolation(t, a.ViolationHashMismatch, middle)
		exec(t, `UPDATE public.access_logs SET entry_hash=$2 WHERE id=$1`, middle, hash)
		expectIntact(t)
	})
	t.Run("edited column", func(t *testing.T) {
		exec(t, `UPDATE public.access_logs SET method='eth_forged' WHERE id=$1`, middle)
		expectViolation(t, a.ViolationMalformedRow, middle)
		exec(t, `UPDATE public.access_logs SET method=$2 WHERE id=$1`, middle, method)
		expectIntact(t)
	})
	t.Run("nulled column", func(t *testing.T) {
		var org string
		if err := x.owner.QueryRow(ctx, `SELECT org_id FROM public.access_logs WHERE id=$1`, middle).Scan(&org); err != nil {
			t.Fatal(err)
		}
		exec(t, `UPDATE public.access_logs SET org_id=NULL WHERE id=$1`, middle)
		expectViolation(t, a.ViolationMalformedRow, middle)
		exec(t, `UPDATE public.access_logs SET org_id=$2 WHERE id=$1`, middle, org)
		expectIntact(t)
	})
	t.Run("deleted middle row", func(t *testing.T) {
		exec(t, `CREATE TEMP TABLE saved_middle AS SELECT * FROM public.access_logs WHERE id=$1`, middle)
		exec(t, `DELETE FROM public.access_logs WHERE id=$1`, middle)
		expectViolation(t, a.ViolationHashMismatch, tail)
		exec(t, `INSERT INTO public.access_logs SELECT * FROM saved_middle`)
		expectIntact(t)
	})
	t.Run("edited tail column", func(t *testing.T) {
		var tailMethod string
		if err := x.owner.QueryRow(ctx, `SELECT method FROM public.access_logs WHERE id=$1`, tail).Scan(&tailMethod); err != nil {
			t.Fatal(err)
		}
		exec(t, `UPDATE public.access_logs SET method='eth_forged' WHERE id=$1`, tail)
		expectViolation(t, a.ViolationMalformedRow, tail)
		exec(t, `UPDATE public.access_logs SET method=$2 WHERE id=$1`, tail, tailMethod)
		expectIntact(t)
	})
	t.Run("deleted tail", func(t *testing.T) {
		exec(t, `DELETE FROM public.access_logs WHERE id=$1`, tail)
		expectViolation(t, a.ViolationHeadMismatch, 0)
	})
}
