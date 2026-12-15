package identitybroker

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

func renewalSession(store *evidenceRotationStore) ExpectedSession {
	return ExpectedSession{ActorID: store.family.Actor, SessionID: store.family.ID}
}

// resealEvidence replaces the fixture's stored proof window with another valid one.
func resealEvidence(t *testing.T, s *Service, store *evidenceRotationStore, evidence privadoSessionEvidence) {
	t.Helper()
	payload, err := s.openPrivadoFamily(store.family)
	if err != nil {
		t.Fatal(err)
	}
	payload.Evidence = &evidence
	store.family.Ciphertext, err = s.aes.seal(store.family.EncryptionKeyID, mustJSON(t, payload), privadoFamilyAAD(store.family))
	if err != nil {
		t.Fatal(err)
	}
}

func storedEvidence(t *testing.T, s *Service, store *evidenceRotationStore) privadoSessionEvidence {
	t.Helper()
	payload, err := s.openPrivadoFamily(store.family)
	if err != nil || payload.Evidence == nil {
		t.Fatal("stored evidence unreadable", err)
	}
	return *payload.Evidence
}

func TestPrivadoRenewalAsksForAFreshProofOnlyInsideTheFinalWindow(t *testing.T) {
	// The fixture's evidence lives 100 s, so its window is half of that: 50 s.
	s, store, now, handle, recipient, until := evidenceRotationFixture(t, false)
	original := storedEvidence(t, s, store)

	*now = time.Unix(until-51, 0)
	result, err := s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
	if err != nil {
		t.Fatal(err)
	}
	access, ok := result.Access()
	if !ok || access.Metadata().ExpiresAt.Unix() != until || store.challenges != 0 || store.family.Generation != 1 {
		t.Fatal("renewal before the window did not reissue from stored evidence with the original cutoff")
	}
	_, handle, err = access.Credentials()
	if err != nil {
		t.Fatal(err)
	}

	*now = time.Unix(until-50, 0)
	before := store.family
	result, err = s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
	if err != nil {
		t.Fatal(err)
	}
	pending, ok := result.ProofRequired()
	if !ok || pending.Mode != "renew" || pending.ActorID != before.Actor || pending.BrowserSessionID != before.ID || store.challenges != 1 {
		t.Fatal("renewal inside the window did not ask for a fresh proof of the same session")
	}
	if _, ok := result.Access(); ok {
		t.Fatal("a fresh-proof request also delivered an access token")
	}
	if store.family.Generation != before.Generation || store.family.CurrentHandleHash != before.CurrentHandleHash || store.family.RevokedAt != nil {
		t.Fatal("asking for an early proof rotated or revoked the session")
	}
	if !reflect.DeepEqual(storedEvidence(t, s, store), original) {
		t.Fatal("asking for an early proof changed the stored proof window")
	}
}

func TestPrivadoRenewalWindowIsCappedAtSixtySeconds(t *testing.T) {
	s, store, now, handle, recipient, _ := evidenceRotationFixture(t, false)
	start := now.Unix()
	resealEvidence(t, s, store, privadoSessionEvidence{ClaimsAsOf: start, VerifiedAt: start, NotAfter: start + 300, Predicates: []uint32{1}})

	*now = time.Unix(start+239, 0)
	result, err := s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
	if err != nil {
		t.Fatal(err)
	}
	access, ok := result.Access()
	if !ok || access.Metadata().ExpiresAt.Unix() != start+300 || store.challenges != 0 {
		t.Fatal("a five-minute proof asked for renewal more than sixty seconds early")
	}
	_, handle, err = access.Credentials()
	if err != nil {
		t.Fatal(err)
	}
	*now = time.Unix(start+240, 0)
	result, err = s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := result.ProofRequired(); !ok || store.challenges != 1 {
		t.Fatal("a five-minute proof did not ask for renewal sixty seconds before expiry")
	}
}

func TestPrivadoRenewalWindowCheckedAgainUnderTheSessionLock(t *testing.T) {
	s, store, now, handle, recipient, until := evidenceRotationFixture(t, false)
	*now = time.Unix(until-51, 0)
	store.beforeDecision = func() { *now = time.Unix(until-50, 0) }
	result, err := s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := result.ProofRequired(); !ok || store.challenges != 1 || store.family.Generation != 0 {
		t.Fatal("a renewal that reached the window while waiting reissued from old evidence")
	}
}

func TestPrivadoRenewalInsideTheWindowStillDeniesWrongSessions(t *testing.T) {
	for _, name := range []string{"revoked", "another session", "replayed handle"} {
		t.Run(name, func(t *testing.T) {
			s, store, now, handle, recipient, until := evidenceRotationFixture(t, false)
			expected := renewalSession(store)
			switch name {
			case "revoked":
				revoked := now.Add(time.Second)
				store.family.RevokedAt = &revoked
			case "another session":
				expected.SessionID = uuid.NewString()
			case "replayed handle":
				*now = time.Unix(until-60, 0)
				result, err := s.RenewMultiForSession(t.Context(), handle, recipient, expected)
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := result.Access(); !ok {
					t.Fatal("setup renewal failed")
				}
			}
			*now = time.Unix(until-10, 0)
			result, err := s.RenewMultiForSession(t.Context(), handle, recipient, expected)
			if err == nil || result != nil {
				t.Fatal("wrong session received a renewal outcome inside the window")
			}
			if name == "another session" && !errors.Is(err, ErrSessionChanged) {
				t.Fatal("unexpected error", err)
			}
			if name == "replayed handle" && (!errors.Is(err, ErrRelogin) || store.family.RevokedAt == nil) {
				t.Fatal("a replayed handle inside the window did not revoke the session", err)
			}
		})
	}
}

func TestPrivadoRenewalPrecommitGateAtTheWindowBoundary(t *testing.T) {
	for _, gateAt := range []int64{51, 50} {
		t.Run(map[int64]string{51: "last second before the window", 50: "first second of the window"}[gateAt], func(t *testing.T) {
			s, store, now, handle, recipient, until := evidenceRotationFixture(t, false)
			*now = time.Unix(until-52, 0)
			store.beforeGate = func() { *now = time.Unix(until-gateAt, 0) }
			result, err := s.RenewMultiForSession(t.Context(), handle, recipient, renewalSession(store))
			if err != nil {
				t.Fatal(err)
			}
			_, reissued := result.Access()
			_, proof := result.ProofRequired()
			if gateAt == 51 && (!reissued || store.family.Generation != 1 || store.challenges != 0) {
				t.Fatal("a reissue that committed before the window was refused")
			}
			if gateAt == 50 && (!proof || store.family.Generation != 0 || store.challenges != 1) {
				t.Fatal("a reissue that reached the window at its commit gate was not rolled back to a fresh proof")
			}
		})
	}
}
