package health

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// checkerFor points a Checker at a test server standing in for the edge.
func checkerFor(t *testing.T, h http.HandlerFunc) *Checker {

	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {

		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return NewChecker(host, p)
}

// The data-plane check presents a token at the version's refresh path and
// needs a fresh token back; no password is involved anywhere.
func TestDataPlaneRefreshesAtTheVersionsPath(t *testing.T) {

	for version, want := range map[string]string{"0.40.4": RefreshPath, "0.22.55": LegacyRefreshPath} {

		var gotPath, gotAuth, gotHost string
		c := checkerFor(t, func(w http.ResponseWriter, r *http.Request) {

			gotPath, gotAuth, gotHost = r.URL.Path, r.Header.Get("Authorization"), r.Host
			_, _ = w.Write([]byte(`{"token":"fresh"}`))
		})
		if err := c.DataPlane(context.Background(), "demo.apps.localhost", version, "signed"); err != nil {

			t.Fatalf("%s: %v", version, err)
		}
		if gotPath != want || gotAuth != "signed" || gotHost != "demo.apps.localhost" {

			t.Errorf("%s: path %q auth %q host %q", version, gotPath, gotAuth, gotHost)
		}
	}
}

func TestDataPlaneFailsWithoutAFreshToken(t *testing.T) {

	for name, h := range map[string]http.HandlerFunc{
		"rejected": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"no token": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) },
	} {

		if err := checkerFor(t, h).DataPlane(context.Background(), "demo.apps.localhost", "0.40.4", "signed"); err == nil {

			t.Errorf("%s: passed", name)
		}
	}
}

// The probe key rides on the control plane's own liveness and data-plane
// checks only. Smoke requests stand in for the tenant's traffic, and the
// tenant should see them in its logs.
func TestProbeKeyOnlyOnPlatformProbes(t *testing.T) {

	got := map[string]string{}
	c := checkerFor(t, func(w http.ResponseWriter, r *http.Request) {

		got[r.Method+" "+r.URL.Path] = r.Header.Get(ProbeHeader)
		_, _ = w.Write([]byte(`{"token":"fresh"}`))
	})
	ctx := WithProbeKey(context.Background(), "k3y")
	if err := c.Ping(ctx, "demo.apps.localhost"); err != nil {

		t.Fatal(err)
	}
	if err := c.DataPlane(ctx, "demo.apps.localhost", "0.42.3", "signed"); err != nil {

		t.Fatal(err)
	}
	if err := c.Expect(ctx, "demo.apps.localhost", http.MethodGet, "/api/smoke", http.StatusOK); err != nil {

		t.Fatal(err)
	}
	if got["GET "+HealthPath] != "k3y" || got["POST "+RefreshPath] != "k3y" {

		t.Errorf("probe key missing from platform probes: %v", got)
	}
	if got["GET /api/smoke"] != "" {

		t.Errorf("smoke request carried the probe key: %v", got)
	}

	// No key in the context, no header.
	got = map[string]string{}
	if err := c.Ping(context.Background(), "demo.apps.localhost"); err != nil {

		t.Fatal(err)
	}
	if v, ok := got["GET "+HealthPath]; !ok || v != "" {

		t.Errorf("probe header sent without a key: %q", v)
	}
}
