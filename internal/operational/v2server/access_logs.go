package v2server

import (
	"privacy-proxy/internal/accesslog"
	"privacy-proxy/internal/operational/activitysource"
	"time"
)

func (g *runtimeGeneration) mountAccessLogs(p *dataPlane) error {
	keys, e := dataKeys(g.config.Protected.AdminCursorKeys)
	if e != nil {
		return e
	}
	keys = g.deriveCursorKeys("access-logs", keys)
	ring := accesslog.Keys{Active: accesslog.Key{ID: keys.Active.ID, Bytes: keys.Active.Bytes}}
	if keys.Previous != nil {
		ring.Previous = &accesslog.Key{ID: keys.Previous.ID, Bytes: keys.Previous.Bytes}
	}
	service, e := accesslog.New(accesslog.Config{Snapshot: g.core, Reader: activitysource.AdminReader{Store: p.activityReader}, Expected: p.activityReader.Metadata(), Clock: time.Now, Keys: ring})
	if e != nil {
		return e
	}
	handler, e := accesslog.NewHandler(service, p.recorder)
	if e != nil {
		return e
	}
	handler.Register(g.handler)
	return nil
}
