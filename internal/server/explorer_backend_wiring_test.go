package server

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"privacy-proxy/internal/explorer"
)

// The explorer reads chain data through the indexer's gRPC API. Without
// INDEXER_URL there is no SQL-only explorer: the backend is not built, the
// explorer database is never opened, and the explorer endpoints answer 503
// (explorerStore stays nil, see explorer_nil_store_test.go).

func TestBuildExplorerBackend_RequiresIndexerURL(t *testing.T) {
	b, err := buildExplorerBackend(nil, "")
	if err == nil {
		t.Fatalf("expected an error without INDEXER_URL, got backend %T", b)
	}
	if b != nil {
		t.Fatalf("expected no backend without INDEXER_URL, got %T", b)
	}
}

func TestOpenExplorerBackend_WithoutIndexerURLNeverOpensTheDatabase(t *testing.T) {
	opened := 0
	prev := newExplorerStore
	newExplorerStore = func(string) (*explorer.Store, error) {
		opened++
		return nil, errors.New("must not be called")
	}
	t.Cleanup(func() { newExplorerStore = prev })

	backend, retry, err := openExplorerBackend("postgres://unused@127.0.0.1:1/none", "")
	if backend != nil {
		t.Fatalf("expected no explorer backend without INDEXER_URL, got %T", backend)
	}
	if retry {
		t.Fatal("a missing INDEXER_URL is a configuration error, not something a retry fixes")
	}
	if !errors.Is(err, errIndexerURLRequired) {
		t.Fatalf("expected errIndexerURLRequired, got %v", err)
	}
	if opened != 0 {
		t.Fatalf("the explorer database was opened %d time(s) without INDEXER_URL", opened)
	}
}

func TestOpenExplorerBackend_ExplorerOffWithoutDatabaseURL(t *testing.T) {
	backend, retry, err := openExplorerBackend("", "chain-indexer:50051")
	if backend != nil || retry || err != nil {
		t.Fatalf("expected the explorer to stay off, got backend=%T retry=%v err=%v", backend, retry, err)
	}

	// The off-switch is not silent: the startup log says why.
	logged := captureDefaultLog(t)
	logExplorerBackendState("", "chain-indexer:50051", retry, err)
	if !strings.Contains(logged.String(), "EXPLORER_DATABASE_URL is not set") {
		t.Fatalf("expected a startup line naming EXPLORER_DATABASE_URL, got %q", logged.String())
	}
}

func TestLogExplorerBackendState_FullyOffIsQuiet(t *testing.T) {
	logged := captureDefaultLog(t)
	logExplorerBackendState("", "", false, nil)
	if logged.Len() != 0 {
		t.Fatalf("expected no startup line when the explorer is not configured, got %q", logged.String())
	}
}

// captureDefaultLog routes the default slog logger into a buffer for the
// rest of the test.
func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestOpenExplorerBackend_UnreachableDatabaseIsRetried(t *testing.T) {
	prev := newExplorerStore
	newExplorerStore = func(string) (*explorer.Store, error) { return nil, errors.New("connection refused") }
	t.Cleanup(func() { newExplorerStore = prev })

	backend, retry, err := openExplorerBackend("postgres://unused@127.0.0.1:1/none", "chain-indexer:50051")
	if backend != nil || !retry || err == nil {
		t.Fatalf("expected a retryable failure, got backend=%T retry=%v err=%v", backend, retry, err)
	}
}

func TestOpenExplorerBackend_UsesTheIndexerBackend(t *testing.T) {
	backend, retry, err := openExplorerBackend(sharedTestDBURL(t), "chain-indexer:50051")
	if err != nil || retry {
		t.Fatalf("unexpected failure: retry=%v err=%v", retry, err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	if _, isSQL := backend.(*explorer.Store); isSQL {
		t.Fatal("the explorer backend is the SQL store; it must be the indexer gRPC backend")
	}
}

// The explorer API is read-only towards the indexer's data: there is no
// route that writes a contract ABI into it.
func TestExplorerRoutes_NoABIWrite(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	(&Server{}).registerExplorerRoutes(router)
	for _, r := range router.Routes() {
		if strings.HasSuffix(r.Path, "/abi") {
			t.Fatalf("explorer route %s %s must not exist", r.Method, r.Path)
		}
	}
}
