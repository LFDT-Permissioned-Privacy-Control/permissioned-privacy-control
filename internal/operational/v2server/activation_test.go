package v2server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"privacy-proxy/internal/disclosuredata"
)

func testGeneration(body string) *runtimeGeneration {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
	return &runtimeGeneration{handler: mux}
}

func requestGeneration(g *generationGate, path string) *httptest.ResponseRecorder {
	r := httptest.NewRecorder()
	g.ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
	return r
}

func TestActivationDrainsResponseBeforeSavingAndSwapping(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	old := http.NewServeMux()
	old.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		fmt.Fprint(w, "old")
	})
	gate := &generationGate{active: &runtimeGeneration{handler: old}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	reply := make(chan *httptest.ResponseRecorder, 1)
	go func() { reply <- requestGeneration(gate, "/") }()
	<-entered

	stored := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		installed, err := gate.activate(ctx, testGeneration("new"), func() (bool, error) {
			close(stored)
			return true, nil
		})
		if !installed && err == nil {
			err = errors.New("generation did not install")
		}
		result <- err
	}()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	for {
		gate.mu.Lock()
		draining := gate.drain != nil
		gate.mu.Unlock()
		if draining {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("activation never began draining")
		case <-time.After(time.Millisecond):
		}
	}
	if got := requestGeneration(gate, "/"); got.Code != 503 || got.Header().Get("Retry-After") != "1" {
		t.Fatalf("new request during drain = %d, headers %v", got.Code, got.Header())
	}
	if got := requestGeneration(gate, "/health/live"); got.Code != 204 {
		t.Fatalf("liveness during drain = %d", got.Code)
	}
	select {
	case <-stored:
		t.Fatal("selection was persisted while old response was pending")
	default:
	}
	if _, err := gate.activate(ctx, testGeneration("competing"), func() (bool, error) {
		t.Error("competing activation tried to persist while another drains")
		return true, nil
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("competing activation = %v", err)
	}
	close(release)
	select {
	case got := <-reply:
		if got.Body.String() != "old" || !got.Flushed {
			t.Fatalf("old request result = %q, flushed %t", got.Body, got.Flushed)
		}
	case <-ctx.Done():
		t.Fatal("old response never finished")
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("activation never completed")
	}
	if got := requestGeneration(gate, "/"); got.Body.String() != "new" {
		t.Fatalf("request after activation = %q", got.Body)
	}
}

func TestActivationDrainTimeoutReopensOldGeneration(t *testing.T) {
	gate := &generationGate{active: testGeneration("old"), inFlight: 1}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	installed, err := gate.activate(ctx, testGeneration("new"), func() (bool, error) {
		t.Error("timed-out activation tried to persist")
		return true, nil
	})
	if installed || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("activation = %t, %v", installed, err)
	}
	if got := requestGeneration(gate, "/"); got.Body.String() != "old" {
		t.Fatalf("request after timeout = %d, %q", got.Code, got.Body)
	}
	gate.complete()
}

func TestActivationPersistenceFailure(t *testing.T) {
	for _, renameOccurred := range []bool{false, true} {
		t.Run(fmt.Sprint(renameOccurred), func(t *testing.T) {
			gate := &generationGate{active: testGeneration("old")}
			installed, err := gate.activate(t.Context(), testGeneration("new"), func() (bool, error) {
				return renameOccurred, errors.New("unable to sync active selection")
			})
			if installed || err == nil {
				t.Fatalf("activation = %t, %v", installed, err)
			}
			got := requestGeneration(gate, "/")
			if renameOccurred && got.Code != 503 || !renameOccurred && got.Body.String() != "old" {
				t.Fatalf("request after failed publication = %d, %q", got.Code, got.Body)
			}
		})
	}
}

func TestActivationSelectionAndCursorEpoch(t *testing.T) {
	directory := t.TempDir()
	selection := activeSelection{Config: File{Path: "/approved/current.json", Digest: "sha256:" + fmt.Sprintf("%064x", 1)}, Epoch: "sha256:" + fmt.Sprintf("%064x", 20)}
	written, err := persistSelection(directory, selection)
	if err != nil || !written {
		t.Fatalf("persist = %t, %v", written, err)
	}
	var recovered activeSelection
	if err := readSelection(filepath.Join(directory, activeFile), &recovered); err != nil || recovered != selection {
		t.Fatalf("recovery = %+v, %v", recovered, err)
	}
	if err := os.Chmod(filepath.Join(directory, activeFile), 0o662); err != nil {
		t.Fatal(err)
	}
	if err := readSelection(filepath.Join(directory, activeFile), &recovered); err == nil {
		t.Fatal("accepted group-writable activation selection")
	}
	baseKey := []byte("0123456789abcdef0123456789abcdef")
	first := &runtimeGeneration{cursorEpoch: [32]byte{1}}
	rollback := &runtimeGeneration{cursorEpoch: [32]byte{3}}
	firstKey := string(first.cursorKey("explorer", baseKey))
	if firstKey == string(rollback.cursorKey("explorer", baseKey)) || firstKey == string(first.cursorKey("finance", baseKey)) {
		t.Fatal("cursor key survived rollback or crossed cursor families")
	}
}

// The unmodified bundle and source binding used at A are valid again after
// rollback; only the activation epoch keeps the old continuation retired.
func TestRollbackRejectsPriorDisclosureCursor(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	digest := disclosuredata.Digest(fmt.Sprintf("sha256:%064x", 1))
	ring := disclosuredata.Keys{Active: disclosuredata.Key{ID: "test-key", Bytes: []byte("0123456789abcdef0123456789abcdef")}}
	cursor := func(epoch byte) *disclosuredata.Cursor {
		t.Helper()
		g := &runtimeGeneration{cursorEpoch: [32]byte{epoch}}
		c, err := disclosuredata.NewCursor(g.deriveCursorKeys("disclosure-data", ring))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	actor := "ops:p1:" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	binding := disclosuredata.CursorBinding{Namespace: digest, CaseID: id, CaseVersion: 1, RecipientActorID: actor, BundleDigest: digest,
		RuleDigest: digest, QueryDigest: digest, SourcePlanDigest: digest, RenderGeneration: digest}
	at := time.Unix(1800000000, 0).UTC()
	pos := disclosuredata.Position{Kind: disclosuredata.ActivitySource, Activity: &disclosuredata.ActivityPosition{
		ObservedAtMicros: at.UnixMicro(), ProducerID: id, RunID: id, CompletionOrdinal: "1", RecordID: id}}
	old, err := cursor(1).Seal(binding, digest, []disclosuredata.SourceRef{{Kind: disclosuredata.ActivitySource, ID: digest}}, pos, at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cursor(1).Open(old, binding, at); err != nil {
		t.Fatalf("original activation refused its own cursor: %v", err)
	}
	for _, epoch := range []byte{2, 3} {
		if _, err = cursor(epoch).Open(old, binding, at); err == nil {
			t.Fatalf("activation %d revived the cursor", epoch)
		}
	}
}

func TestActivationRejectsStaleCandidateBeforeOpeningArtifacts(t *testing.T) {
	directory := t.TempDir()
	active := testGeneration("old")
	server := &Server{reloadDirectory: directory, active: active, activeConfig: File{Digest: "sha256:" + fmt.Sprintf("%064x", 2)}}
	server.gate.active = active
	path := filepath.Join(directory, candidateFile)
	stale := fmt.Sprintf(`{"config":{"path":"/unavailable/old.json","sha256":"sha256:%064x"},"expectedActive":"sha256:%064x"}`, 3, 1)
	if err := os.WriteFile(path, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := server.Reload(t.Context()); !errors.Is(err, ErrInvalid) || server.active != active {
		t.Fatalf("stale candidate changed the active generation: %v", err)
	}
	if got := requestGeneration(&server.gate, "/"); got.Body.String() != "old" {
		t.Fatalf("stale candidate disrupted the running handler = %d, %q", got.Code, got.Body)
	}
}
