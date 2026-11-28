package reconcile

import (
	"context"
	"fmt"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/config"
	"github.com/citadel-ai-apps/citadel/internal/driver"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

// thrashSampleEvery is the minimum gap between two pressure samples of one
// tenant. Rates over a shorter gap are noise, and every sample is a Docker
// stats call.
const thrashSampleEvery = 30 * time.Second

// thrashPSIFull is the memory.pressure "full avg10" (percent) above which a
// tenant at its limit counts as thrashing whatever its read rate.
const thrashPSIFull = 20.0

// thrashReadFloor is the read rate that counts as heavy when no read cap is
// configured to compare against.
const thrashReadFloor = 20 << 20

// thrashState is one tenant's thrash tracking, in memory.
type thrashState struct {
	at        time.Time
	maxEvents uint64
	readBytes uint64
	// since is when the current unbroken run of bad samples began; zero when
	// the last sample was fine.
	since   time.Time
	flagged bool
	reason  string
}

// thrashVerdict decides whether one interval between samples looks like
// thrashing: the cgroup hit memory.max during it AND it either read heavily
// or spent a real share of its time fully stalled on memory.
//
// Both halves matter. Hitting the limit alone is what a healthy cache-heavy
// tenant does; heavy reads alone are a tenant doing real work. A thrashing
// tenant is stuck at its limit and re-reading the same data at the disk's
// full speed.
//
// ok is false when the interval says nothing (the counters went backwards: a
// new container). The caller then keeps its current verdict: a tenant that was
// OOM-killed for thrashing and restarted has not stopped thrashing.
func thrashVerdict(prev thrashState, cur driver.Stats, now time.Time, readCap uint64) (bad, ok bool, readRate float64) {

	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 || cur.ReadBytes < prev.readBytes || cur.MemMaxEvents < prev.maxEvents {

		return false, false, 0
	}
	readRate = float64(cur.ReadBytes-prev.readBytes) / dt
	hitLimit := cur.MemMaxEvents > prev.maxEvents
	heavy := float64(thrashReadFloor)
	if readCap > 0 {

		heavy = 0.8 * float64(readCap)
	}
	return hitLimit && (readRate >= heavy || cur.MemPressureFull10 >= thrashPSIFull), true, readRate
}

// sampleThrash updates the tenant's thrash tracking and reports a change on
// the drift board and in the audit log.
//
// Reporting only: with the IO cap in place a thrashing tenant hurts itself,
// not the node. What the flag changes is the restart ladder (see
// thrashReason): restarting a tenant whose data no longer fits its memory
// fixes nothing, so it is neither restarted for failing probes nor marked
// failed for it.
func (r *Reconciler) sampleThrash(ctx context.Context, t store.Tenant) {

	now := time.Now()
	var prev thrashState
	if v, ok := r.thrash.Load(t.ID); ok {

		prev = v.(thrashState)
	}
	if !prev.at.IsZero() && now.Sub(prev.at) < thrashSampleEvery {

		return
	}
	st, err := r.drv.Stats(ctx, driver.Handle{TenantID: t.ID, Name: config.ContainerName(t.Slug)})
	if err != nil || !st.CgroupOK {

		return
	}
	next := prev
	next.at, next.maxEvents, next.readBytes = now, st.MemMaxEvents, st.ReadBytes
	if prev.at.IsZero() {

		r.thrash.Store(t.ID, next)
		return
	}

	bad, ok, readRate := thrashVerdict(prev, st, now, r.cfg.TenantIOReadBps)
	switch {

	case !ok:
		// New baseline only.

	case bad && next.since.IsZero():
		next.since = now

	case bad && !next.flagged && now.Sub(next.since) >= r.cfg.ThrashWindow.D():
		next.flagged = true
		next.reason = r.thrashDetail(t, st, readRate)
		r.log.Warn("tenant is thrashing: its data no longer fits its memory limit",
			"tenant", t.ID, "detail", next.reason)
		r.drift.Record(Drift{Kind: DriftThrashing, TenantID: t.ID, Detail: next.reason})
		r.auditTenant(ctx, t.ID, auditlog.ActionThrashing, "tenant/"+t.ID, map[string]any{
			"mem_bytes": st.MemBytes, "mem_limit": st.MemLimit,
			"read_bps": uint64(readRate), "mem_psi_full10": st.MemPressureFull10,
		})

	case !bad:
		next.since = time.Time{}
		if next.flagged {

			next.flagged, next.reason = false, ""
			r.drift.Clear(DriftThrashing, t.ID)
			r.log.Info("tenant is no longer thrashing", "tenant", t.ID)
		}
	}
	r.thrash.Store(t.ID, next)
}

// thrashDetail is the drift line: what the tenant is using, and what to do.
func (r *Reconciler) thrashDetail(t store.Tenant, st driver.Stats, readRate float64) string {

	data := ""
	if used, _, err := r.fs.Usage(t.ID); err == nil {

		data = fmt.Sprintf(", data %d MiB", used>>20)
	}
	return fmt.Sprintf("thrashing: memory %d/%d MiB%s, reading %.1f MiB/s from disk; "+
		"the memory limit is too small for the data: resize the tenant or trim its logs",
		st.MemBytes>>20, st.MemLimit>>20, data, readRate/(1<<20))
}

// thrashReason returns the current thrash report for a tenant, or "".
func (r *Reconciler) thrashReason(tenantID string) string {

	if v, ok := r.thrash.Load(tenantID); ok {

		if s := v.(thrashState); s.flagged {

			return s.reason
		}
	}
	return ""
}

// forgetRuntime drops what this process tracks about a running tenant (probe
// times, thrash state) once it is no longer meant to run, so a stopped tenant
// does not sit on the drift board as thrashing and a restarted one is probed
// from scratch.
func (r *Reconciler) forgetRuntime(tenantID string) {

	r.probes.Delete(tenantID)
	if v, ok := r.thrash.LoadAndDelete(tenantID); ok && v.(thrashState).flagged {

		r.drift.Clear(DriftThrashing, tenantID)
	}
}
