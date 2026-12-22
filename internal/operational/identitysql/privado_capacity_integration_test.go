package identitysql_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	f "privacy-proxy/internal/brokertest"
	b "privacy-proxy/internal/identitybroker"
	"privacy-proxy/internal/operational/identitysql"
)

func TestActualPrivadoCapacityIncludesExpiredOldEpochUntilDeletion(t *testing.T) {
	x := setup(t)
	proof, e := identitysql.OpenProofV2(t.Context(), x.proofDSN, x.scope, x.clock)
	if e != nil {
		t.Fatal(e)
	}
	defer proof.Close()
	p := storeChallenge(x)
	gate := func() error { return nil }
	if e = x.one.InsertPrivadoLoginChallenge(t.Context(), x.scope, p, gate); e != nil {
		t.Fatal(e)
	}
	p, e = proof.ReadPrivadoChallenge(t.Context(), x.scope, p.ID)
	if e != nil {
		t.Fatal(e)
	}
	offer := storeOffer(t, p)
	// PUBLIC SYNTHETIC SQL-shape rows: not proofs and never passed to a
	// verifier.63 max-size old expired envelopes exhaust BYTES before COUNT.
	d := b.Hash("public-capacity").String()
	oldEpoch := uuid.NewString()
	oldTime := x.clock().Truncate(time.Second).Add(-200 * time.Second)
	expired := oldTime.Add(100 * time.Second)
	holder := f.PublicFixtureDID(t, 88)
	_, e = x.owner.Exec(t.Context(), `WITH added AS(INSERT INTO ops_identity_v2.privado_challenges(request_id,namespace,recovery_epoch,profile_id,profile_digest,recipient_hash,mode,encryption_key_id,context_ciphertext,created_at,expires_at)SELECT gen_random_uuid(),$1,$2::uuid,'role',$3,$4,'login','test',$5,$6,$7 FROM generate_series(1,63) RETURNING request_id) INSERT INTO ops_identity_v2.privado_offers(request_id,namespace,recovery_epoch,context_digest,proof_digest,holder_did,actor_id,network,profile_id,profile_digest,source_auth_digest,identity_digest,profile_plan_digest,network_plan_digest,document_plan_digest,claims_as_of,not_after,verified_at,encryption_key_id,proof_ciphertext)SELECT request_id,$1,$2::uuid,$4,$4,$8,'ops:p1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA','polygon:mumbai','role',$3,$3,$3,$3,$3,$3,$9,$10,$9,'test',$11 FROM added`, x.scope.Namespace.String(), oldEpoch, d, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 28), oldTime, expired, holder, oldTime.Unix(), expired.Unix(), bytes.Repeat([]byte{3}, b.MaxPrivadoCipherBytes))
	if e != nil {
		t.Fatal(e)
	}
	offer.Ciphertext = bytes.Repeat([]byte{4}, b.MaxPrivadoCipherBytes)
	if _, e = proof.InstallPrivadoOffer(t.Context(), x.scope, p, offer, gate); !errors.Is(e, b.ErrConflict) {
		t.Fatal("expired oldepoch bytes ignored", e)
	}
	offer.Ciphertext = bytes.Repeat([]byte{4}, 28)
	if c, e := proof.InstallPrivadoOffer(t.Context(), x.scope, p, offer, gate); e != nil || !c.Committed || c.Kind != b.OfferInserted {
		t.Fatal("smaller64th envelope should fit both caps", c, e)
	}
	second := storeChallenge(x)
	if e = x.one.InsertPrivadoLoginChallenge(t.Context(), x.scope, second, gate); e != nil {
		t.Fatal(e)
	}
	// Admitting a challenge deletes expired challenges, any epoch; their
	// offers cascade, so the expired envelopes stop holding offer capacity.
	var old int
	if e = x.owner.QueryRow(t.Context(), `SELECT count(*) FROM ops_identity_v2.privado_challenges WHERE recovery_epoch=$1::uuid`, oldEpoch).Scan(&old); e != nil || old != 0 {
		t.Fatal("expired old-epoch challenges left after admission", old, e)
	}
	second, e = proof.ReadPrivadoChallenge(t.Context(), x.scope, second.ID)
	if e != nil {
		t.Fatal(e)
	}
	if c, e := proof.InstallPrivadoOffer(t.Context(), x.scope, second, storeOffer(t, second), gate); e != nil || !c.Committed {
		t.Fatal("cascaded proof deletion did not restore capacity", c, e)
	}
	// Unexpired rows of an old epoch still count toward the namespace bound.
	now := x.clock().Truncate(time.Second)
	_, e = x.owner.Exec(t.Context(), `INSERT INTO ops_identity_v2.privado_challenges(request_id,namespace,recovery_epoch,profile_id,profile_digest,recipient_hash,mode,encryption_key_id,context_ciphertext,created_at,expires_at)SELECT gen_random_uuid(),$1,$2::uuid,'role',$3,$4,'login','test',$5,$6,$7 FROM generate_series(1,$8::integer)`, x.scope.Namespace.String(), oldEpoch, d, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 28), now.Add(-10*time.Second), now.Add(200*time.Second), b.MaxPrivadoChallenges-2)
	if e != nil {
		t.Fatal(e)
	}
	if e = x.one.InsertPrivadoLoginChallenge(t.Context(), x.scope, storeChallenge(x), gate); !errors.Is(e, b.ErrConflict) {
		t.Fatal("unexpired old-epoch contexts ignored", e)
	}
	// The retention command still removes expired challenges in bounded batches.
	if _, e = x.owner.Exec(t.Context(), `DELETE FROM ops_identity_v2.privado_challenges WHERE recovery_epoch=$1::uuid`, oldEpoch); e != nil {
		t.Fatal(e)
	}
	_, e = x.owner.Exec(t.Context(), `INSERT INTO ops_identity_v2.privado_challenges(request_id,namespace,recovery_epoch,profile_id,profile_digest,recipient_hash,mode,encryption_key_id,context_ciphertext,created_at,expires_at)SELECT gen_random_uuid(),$1,$2::uuid,'role',$3,$4,'login','test',$5,$6,$7 FROM generate_series(1,300)`, x.scope.Namespace.String(), oldEpoch, d, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 28), oldTime, expired)
	if e != nil {
		t.Fatal(e)
	}
	retention, e := identitysql.OpenRetentionV2(t.Context(), x.retentionDSN, x.scope, x.clock)
	if e != nil {
		t.Fatal(e)
	}
	defer retention.Close()
	counts, e := retention.CleanupOnce(t.Context(), 256)
	if e != nil || counts.PrivadoChallenges != 256 {
		t.Fatal("bounded parent retention", counts, e)
	}
}

// Expired challenges must not hold the namespace bound: admitting a new
// challenge removes a bounded batch of expired ones first. Unexpired rows
// still count, so the stored-row bound holds for live challenges.
func TestActualPrivadoExpiredChallengesDoNotBlockNewSignIn(t *testing.T) {
	x := setup(t)
	gate := func() error { return nil }
	d := b.Hash("public-capacity").String()
	now := x.clock().Truncate(time.Second)
	fill := func(created, expires time.Time) {
		t.Helper()
		if _, e := x.owner.Exec(t.Context(), `DELETE FROM ops_identity_v2.privado_challenges`); e != nil {
			t.Fatal(e)
		}
		if _, e := x.owner.Exec(t.Context(), `INSERT INTO ops_identity_v2.privado_challenges(request_id,namespace,recovery_epoch,profile_id,profile_digest,recipient_hash,mode,encryption_key_id,context_ciphertext,created_at,expires_at)SELECT gen_random_uuid(),$1,$2::uuid,'role',$3,$4,'login','test',$5,$6,$7 FROM generate_series(1,$8::integer)`, x.scope.Namespace.String(), x.scope.State.RecoveryEpoch, d, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 28), created, expires, b.MaxPrivadoChallenges); e != nil {
			t.Fatal(e)
		}
	}
	rows := func() int {
		t.Helper()
		var n int
		if e := x.owner.QueryRow(t.Context(), `SELECT count(*) FROM ops_identity_v2.privado_challenges`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}

	fill(now.Add(-200*time.Second), now.Add(-100*time.Second))
	if e := x.one.InsertPrivadoLoginChallenge(t.Context(), x.scope, storeChallenge(x), gate); e != nil {
		t.Fatal("expired challenges blocked a new sign-in", e)
	}
	if n, want := rows(), b.MaxPrivadoChallenges-256+1; n != want {
		t.Fatalf("expired challenges removed per admission: %d rows left, want %d", n, want)
	}

	fill(now.Add(-10*time.Second), now.Add(200*time.Second))
	if e := x.one.InsertPrivadoLoginChallenge(t.Context(), x.scope, storeChallenge(x), gate); !errors.Is(e, b.ErrConflict) {
		t.Fatal("unexpired challenges must keep the namespace bound", e)
	}
}
