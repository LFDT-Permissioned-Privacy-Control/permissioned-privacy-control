package v2server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"privacy-proxy/internal/policybundle"
	"privacy-proxy/internal/strictjson"
)

const (
	candidateFile = "candidate.json"
	activeFile    = "active.json"
)

type reloadCandidate struct {
	Config         File   `json:"config"`
	ExpectedActive string `json:"expectedActive"`
}

type activeSelection struct {
	Config File   `json:"config"`
	Epoch  string `json:"epoch"`
}

// OpenReloadable uses the startup pin as the deployment anchor. A persisted
// selection is revalidated against it before any stable resource is opened.
func OpenReloadable(ctx context.Context, base File, directory string) (*Server, error) {
	if ctx == nil || !filepath.IsAbs(directory) || !filepath.IsAbs(base.Path) {
		return nil, ErrInvalid
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return nil, ErrInvalid
	}
	baseline, err := ReadConfig(base.Path, base.Digest)
	if err != nil {
		return nil, err
	}
	selection := activeSelection{Config: base}
	var epoch [32]byte
	activePath := filepath.Join(directory, activeFile)
	_, err = os.Lstat(activePath)
	recovered := err == nil
	if recovered {
		if readSelection(activePath, &selection) != nil {
			return nil, ErrInvalid
		}
		epoch, err = digest(selection.Epoch)
		if err != nil || epoch == ([32]byte{}) {
			return nil, ErrInvalid
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, ErrInvalid
	} else if _, err := rand.Read(epoch[:]); err != nil {
		return nil, err
	}
	current := baseline
	if selection.Config != base {
		validation, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		core, err := load(validation, baseline.Core, policybundle.RuntimeCreationObservedProfileID)
		if err != nil {
			return nil, fmt.Errorf("reload anchor Core bundle: %w", ErrInvalid)
		}
		current, _, err = validatedReload(validation, baseline, core, selection.Config)
		if err != nil {
			return nil, err
		}
	}
	s, err := open(ctx, current, epoch)
	if err != nil {
		return nil, err
	}
	if !recovered {
		selection.Epoch = epochDigest(epoch)
		if _, err := persistSelection(directory, selection); err != nil {
			s.Close()
			return nil, fmt.Errorf("persist initial policy selection: %w", err)
		}
	}
	s.reloadDirectory = directory
	s.activeConfig = selection.Config
	s.gate.active = s.active
	return s, nil
}

// Reload reads the local deployment operator's candidate and publishes at most
// one complete, durably selected generation. It is never a network endpoint.
func (s *Server) Reload(parent context.Context) error {
	if parent == nil || s.reloadDirectory == "" {
		return ErrInvalid
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	if s.closed.Load() || s.gate.broken || parent.Err() != nil {
		return ErrInvalid
	}
	var candidate reloadCandidate
	if readSelection(filepath.Join(s.reloadDirectory, candidateFile), &candidate) != nil || candidate.ExpectedActive != s.activeConfig.Digest {
		return fmt.Errorf("reload selection is invalid or stale: %w", ErrInvalid)
	}
	if candidate.Config == s.activeConfig {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	config, core, err := validatedReload(ctx, s.active.config, s.active.core, candidate.Config)
	if err != nil {
		return err
	}
	var epoch [32]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return err
	}
	next, err := s.buildGeneration(ctx, config, core, epoch)
	if err != nil {
		return err
	}
	selection := activeSelection{Config: candidate.Config, Epoch: epochDigest(epoch)}
	drain, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	installed, err := s.gate.activate(drain, next, func() (bool, error) {
		return persistSelection(s.reloadDirectory, selection)
	})
	if !installed {
		next.release()
		return err
	}
	old := s.active
	s.active, s.activeConfig = next, candidate.Config
	old.release()
	slog.Info("policy activation complete", "manifest_digest", core.Metadata().ManifestDigest, "config_digest", candidate.Config.Digest)
	return nil
}

func epochDigest(epoch [32]byte) string { return "sha256:" + hex.EncodeToString(epoch[:]) }

func readSelection(path string, target any) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return ErrInvalid
	}
	raw, err := readFile(path, 8<<10)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	value, err := strictjson.ReadValue(decoder, 0, 5)
	if err != nil {
		return ErrInvalid
	}
	if _, err := decoder.Token(); err != io.EOF || strictjson.ExactDecode(value, target) != nil {
		return ErrInvalid
	}
	return nil
}

func persistSelection(directory string, selection activeSelection) (bool, error) {
	f, err := os.CreateTemp(directory, ".active-")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	dir, err := os.Open(directory)
	if err != nil {
		_ = f.Close()
		return false, err
	}
	defer dir.Close()
	writeErr := json.NewEncoder(f).Encode(selection)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return false, err
	}
	if err := os.Rename(f.Name(), filepath.Join(directory, activeFile)); err != nil {
		return false, err
	}
	// Rename happened. If directory durability cannot be confirmed the gate
	// stays closed, since resuming the old generation could disagree with disk.
	return true, dir.Sync()
}

func validatedReload(ctx context.Context, previous Config, active *policybundle.CatalogSnapshot, file File) (Config, *policybundle.CatalogSnapshot, error) {
	if !filepath.IsAbs(file.Path) {
		return Config{}, nil, ErrInvalid
	}
	candidate, err := ReadConfig(file.Path, file.Digest)
	if err != nil || !sameReloadConfig(previous, candidate) {
		return Config{}, nil, fmt.Errorf("reload changes the pinned deployment configuration: %w", ErrInvalid)
	}
	core, err := load(ctx, candidate.Core, policybundle.RuntimeCreationObservedProfileID)
	if err != nil || !policybundle.AllowsReadGrantReload(active, core) {
		return Config{}, nil, fmt.Errorf("reload changes unsupported Core policy: %w", ErrInvalid)
	}
	if !samePolicyPins(previous, candidate) {
		return Config{}, nil, fmt.Errorf("reload changes the pinned consumer policy: %w", ErrInvalid)
	}
	return candidate, core, nil
}

func sameReloadConfig(previous, candidate Config) bool {
	previous.Core.Directory, previous.Core.ManifestDigest = candidate.Core.Directory, candidate.Core.ManifestDigest
	previous.SSO.Runtime = candidate.SSO.Runtime
	previous.Data.MetadataPolicy = candidate.Data.MetadataPolicy
	previous.Data.StatePolicy = candidate.Data.StatePolicy
	previous.Data.HistoryPolicy = candidate.Data.HistoryPolicy
	return reflect.DeepEqual(previous, candidate)
}

func samePolicyPins(previous, candidate Config) bool {
	pins := []struct {
		active, next File
		digestField  string
	}{
		{previous.SSO.Runtime, candidate.SSO.Runtime, "coreManifestDigest"},
		{previous.Data.MetadataPolicy, candidate.Data.MetadataPolicy, "bundleManifestDigest"},
		{previous.Data.StatePolicy, candidate.Data.StatePolicy, "bundleManifestDigest"},
		{previous.Data.HistoryPolicy, candidate.Data.HistoryPolicy, "bundleManifestDigest"},
	}
	for _, pin := range pins {
		active, err := normalizedPin(pin.active, pin.digestField, previous.Core.ManifestDigest)
		if err != nil {
			return false
		}
		next, err := normalizedPin(pin.next, pin.digestField, candidate.Core.ManifestDigest)
		if err != nil || !reflect.DeepEqual(active, next) {
			return false
		}
	}
	return true
}

func normalizedPin(file File, field, manifest string) (map[string]any, error) {
	raw, err := readPinned(file, 64<<10)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := strictjson.ReadValue(decoder, 0, 16)
	object, ok := value.(map[string]any)
	if err != nil || !ok || object[field] != manifest {
		return nil, ErrInvalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	delete(object, field)
	return object, nil
}

// generationGate pins each admitted request through its last write. A pending
// activation closes admission before it waits, keeping the drain bounded.
type generationGate struct {
	mu       sync.Mutex
	active   *runtimeGeneration
	inFlight int
	drain    chan struct{}
	broken   bool
}

func (g *generationGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path == "/health/live" {
		live(w, r)
		return
	}
	g.mu.Lock()
	active := g.active
	if g.drain != nil || g.broken || active == nil {
		g.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	g.inFlight++
	g.mu.Unlock()
	defer g.complete()
	active.handler.ServeHTTP(w, r)
	// net/http otherwise defers sending small responses until ServeHTTP
	// returns, after the deferred release of this generation's last request.
	_ = http.NewResponseController(w).Flush()
}

func (g *generationGate) complete() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inFlight--
	if g.inFlight == 0 && g.drain != nil {
		close(g.drain)
	}
}

func (g *generationGate) activate(ctx context.Context, next *runtimeGeneration, persist func() (bool, error)) (bool, error) {
	g.mu.Lock()
	if g.drain != nil || g.broken {
		g.mu.Unlock()
		return false, ErrInvalid
	}
	wait := make(chan struct{})
	g.drain = wait
	if g.inFlight == 0 {
		close(wait)
	}
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.drain = nil
		g.mu.Unlock()
	}()
	select {
	case <-wait:
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	written, err := persist()
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.broken = written
		return false, fmt.Errorf("persist policy activation: %w", err)
	}
	g.active = next
	return true, nil
}
