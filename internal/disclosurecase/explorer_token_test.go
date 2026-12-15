package disclosurecase_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	c "privacy-proxy/internal/disclosurecase"
	d "privacy-proxy/internal/disclosuredata"
	p "privacy-proxy/internal/disclosurepolicy"
	f "privacy-proxy/internal/disclosuretest"
)

// The Explorer read token may list, inspect and read cases with the same
// authority as the user's own token, but it can never create or revoke one.
func TestExplorerTokenReadsCasesButCannotCreateOrRevoke(t *testing.T) {
	snapshot := f.Snapshot(t, nil)
	catalog, _ := snapshot.Disclosure()
	rule, _ := catalog.Rule("auditor")
	epoch, err := c.Namespace(snapshot.Metadata(), "epoch")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(f.Now, 0).UTC()
	store := &metadataRoleStore{auditProjectionStore: auditProjectionStore{current: c.Case{
		ID: uuid.NewString(), Epoch: epoch, CreatorActor: f.Actor(f.Subject), RecipientActor: f.Actor(f.Subject),
		RuleID: "auditor", DataOrg: f.Org, OriginalRuleDigest: rule.Digest(), OriginalBundleDigest: string(snapshot.Metadata().ManifestDigest),
		RequestDigest: "sha256:" + strings.Repeat("a", 64), Scope: f.Scope(), Reference: "EXPLORER-1", Purpose: "Explorer read", Status: "open", Version: 1,
		CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), IdempotencyKey: uuid.NewString(),
	}}}
	cfg := c.Config{Snapshot: snapshot, Clock: func() time.Time { return now }, Store: store, StoreEpoch: "epoch", CursorKeys: c.CursorKeys{Active: c.CursorKey{ID: "metadata", Key: bytes.Repeat([]byte{3}, 32)}}}
	service, err := c.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	subject := "cccccccc-cccc-cccc-cccc-cccccccccccc"
	explorer := f.ExplorerToken(t, snapshot, subject, "Readonly")
	written := func(response *c.Response, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var body bytes.Buffer
		if _, err := response.WriteTo(&body); err != nil {
			t.Fatal(err)
		}
		return body.Bytes()
	}
	if !bytes.Contains(written(service.Get(t.Context(), explorer, store.current.ID)), []byte(store.current.Purpose)) {
		t.Fatal("Explorer token could not read case detail")
	}
	if !bytes.Contains(written(service.List(t.Context(), explorer, c.ListOptions{Role: "data-org-admin", Organization: f.Org})), []byte(store.current.ID)) {
		t.Fatal("Explorer token could not list cases")
	}
	written(service.Audit(t.Context(), explorer, store.current.ID, "", 50))
	if response, err := service.Revoke(t.Context(), explorer, store.current.ID, "Not from the Explorer"); !errors.Is(err, c.ErrUnauthorized) || response != nil || store.managementWrites != 0 {
		t.Fatal("Explorer token revoked a case", err)
	}
	request := c.CreateRequest{RuleID: "auditor", RecipientActorID: f.Actor(f.Subject), CaseReference: "EXPLORER-CREATE", Purpose: "No creation", LegalBasis: "Not permitted", Scope: f.Scope(), ExpiresAt: f.Now + 60, IdempotencyKey: uuid.NewString()}
	if response, err := service.Create(t.Context(), explorer, request); !errors.Is(err, c.ErrUnauthorized) || response != nil {
		t.Fatal("Explorer token created a case", err)
	}
	if response, err := service.Create(t.Context(), f.ExplorerToken(t, snapshot, f.AdminSubject, "Admin"), request); !errors.Is(err, c.ErrUnauthorized) || response != nil {
		t.Fatal("Explorer token of an administrator created a case", err)
	}
	protected, err := c.NewWithData(cfg, sourceConfig(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	// Read authenticates the Explorer token; this actor's role then has no
	// protected-data authority, exactly as with the Core token.
	_, explorerErr := protected.Read(t.Context(), explorer, store.current.ID, d.Query{Version: 1, Resource: p.ActivitySummary, View: d.Report})
	_, coreErr := protected.Read(t.Context(), f.Token(t, snapshot, subject, "Readonly"), store.current.ID, d.Query{Version: 1, Resource: p.ActivitySummary, View: d.Report})
	if errors.Is(explorerErr, c.ErrUnauthorized) || !errors.Is(explorerErr, coreErr) {
		t.Fatal("protected read treats the Explorer token differently from the Core token", explorerErr, coreErr)
	}
}
