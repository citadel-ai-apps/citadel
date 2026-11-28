package reconcile

import (
	"testing"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/driver"
)

func TestProbeDue(t *testing.T) {

	now := time.Now()
	h, dp := time.Minute, 10*time.Minute
	cases := []struct {
		name        string
		healthy     bool
		last        probeTimes
		ping, plane bool
	}{
		{"not healthy probes everything", false, probeTimes{ping: now, dataPlane: now}, true, true},
		{"healthy, never probed by this process", true, probeTimes{}, true, true},
		{"healthy, both recent", true, probeTimes{ping: now.Add(-10 * time.Second), dataPlane: now.Add(-time.Minute)}, false, false},
		{"healthy, ping due", true, probeTimes{ping: now.Add(-2 * time.Minute), dataPlane: now.Add(-2 * time.Minute)}, true, false},
		{"healthy, data plane due brings a ping", true, probeTimes{ping: now, dataPlane: now.Add(-11 * time.Minute)}, true, true},
	}
	for _, c := range cases {

		ping, plane := probeDue(c.healthy, c.last, now, h, dp)
		if ping != c.ping || plane != c.plane {

			t.Errorf("%s: got ping=%v dataPlane=%v, want %v %v", c.name, ping, plane, c.ping, c.plane)
		}
	}
}

func TestProbeKeyIsPerTenantAndStable(t *testing.T) {

	a, b := probeKeyFor("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), probeKeyFor("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if a == b || a != probeKeyFor("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") || len(a) != 64 {

		t.Fatalf("probe keys: %q %q", a, b)
	}
}

func TestThrashVerdict(t *testing.T) {

	t0 := time.Now()
	prev := thrashState{at: t0, maxEvents: 100, readBytes: 0}
	at := t0.Add(30 * time.Second)
	readCap := uint64(10 << 20)

	// At the limit and reading at the cap: the incident.
	if bad, ok, _ := thrashVerdict(prev, driver.Stats{MemMaxEvents: 5000, ReadBytes: 30 * 9 << 20}, at, readCap); !bad || !ok {

		t.Error("stuck at the limit and reading at the cap is thrashing")
	}
	// At the limit, little IO, but fully stalled on memory.
	if bad, _, _ := thrashVerdict(prev, driver.Stats{MemMaxEvents: 101, ReadBytes: 1, MemPressureFull10: 50}, at, readCap); !bad {

		t.Error("stuck at the limit and stalled is thrashing")
	}
	// Reading hard but never at the limit: busy, not thrashing.
	if bad, _, _ := thrashVerdict(prev, driver.Stats{MemMaxEvents: 100, ReadBytes: 30 * 10 << 20}, at, readCap); bad {

		t.Error("heavy reads below the limit are not thrashing")
	}
	// At the limit with a quiet disk: a full cache, not thrashing.
	if bad, _, _ := thrashVerdict(prev, driver.Stats{MemMaxEvents: 200, ReadBytes: 1 << 20}, at, readCap); bad {

		t.Error("hitting the limit alone is not thrashing")
	}
	// Counters reset: a new container, no verdict.
	if _, ok, _ := thrashVerdict(prev, driver.Stats{MemMaxEvents: 3}, at, readCap); ok {

		t.Error("a counter reset must give no verdict")
	}
}

// A recreated container (deploy, restore, upgrade, rollback: any Ensure path)
// inherits none of its predecessor's probe history, so it is not admitted to
// healthy by Ping alone (INV-4).
func TestProbeHistoryDoesNotSurviveARecreate(t *testing.T) {

	now := time.Now()
	old := now.Add(-time.Hour)
	last := probeTimes{started: old, ping: now, dataPlane: now}

	if got := last.forContainer(old); got != last {

		t.Fatalf("same container lost its history: %+v", got)
	}
	for _, started := range []time.Time{now, {}} {

		fresh := last.forContainer(started)
		if ping, plane := probeDue(true, fresh, now, time.Minute, 10*time.Minute); !ping || !plane {

			t.Errorf("started %v: a new container must get the data-plane check, got ping=%v plane=%v", started, ping, plane)
		}
	}
}
