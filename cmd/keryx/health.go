// The daemon's GET /health checker.
//
// cred.ReadHealth answers from disk only: it never refreshes, POSTs, writes or
// creates auth.lock, and it treats a held auth.lock (this daemon's own ticker
// or a peer) as degraded-but-servable when an unexpired access token is on
// disk. This file only maps that closed snapshot onto the proxy's independent
// health vocabulary; the proxy never imports internal/cred.
package main

import (
	"context"
	"time"

	"github.com/10xdev4u-alt/keryx/internal/cred"
	"github.com/10xdev4u-alt/keryx/internal/proxy"
)

// Health is wired into proxy.Config.Health. It is called only for GET /health,
// after the request gates, and is safe to call while a ticker refresh or a 401
// retry holds auth.lock.
func (d *diskCredential) Health(context.Context) proxy.Health {
	now := time.Now()
	if d.now != nil {
		now = d.now()
	}
	h := cred.ReadHealth(d.authPath, d.stateDir, now)
	return proxy.Health{
		OK:           h.OK,
		State:        proxy.HealthState(h.State),
		Reason:       proxy.HealthReason(h.Reason),
		JournalPhase: proxy.HealthJournalPhase(h.JournalPhase),
		CheckedAt:    h.CheckedAt,
	}
}
