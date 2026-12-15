package v2server

import (
	"net/http"
	"privacy-proxy/internal/operational/rpcactivity"
	"time"
)

func (g *runtimeGeneration) mountRPC(p *dataPlane) error {
	// One wrapper owns the N-slot, durable Append and output lifetime for all
	// operation families. Never mount Engine.Handler or an unfiltered node proxy.
	if p.recorder.CheckHealth() != nil {
		return ErrInvalid
	}
	service, e := rpcactivity.New(rpcactivity.Config{Snapshot: g.core, Clock: time.Now, Engine: p.native, Metadata: p.metadata, State: p.state, History: p.history, Explorer: p.explorer, Recorder: p.recorder, Network: p.network})
	if e != nil {
		return e
	}
	explorer, e := service.ExplorerHandler(g.config.ExplorerOrganizationID)
	if e != nil {
		return e
	}
	g.mux.Handle(rpcactivity.ExplorerPattern, explorer)

	selected, e := service.Handler("")
	if e != nil {
		return e
	}
	g.mux.Handle("POST /{$}", selected)
	g.mux.Handle("POST /rpc", selected)
	organizations := map[string]http.Handler{}
	for _, org := range g.core.Organizations() {
		h, e := service.Handler(org.ID)
		if e != nil {
			return e
		}
		organizations[org.ID] = h
	}
	g.mux.HandleFunc(rpcactivity.OrganizationPattern, func(w http.ResponseWriter, r *http.Request) {
		h := organizations[r.PathValue("org_id")]
		if h == nil {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
	return nil
}
