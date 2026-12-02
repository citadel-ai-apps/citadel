package smtprelay

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// LiveConfig is what the manager serves at /config: the tenants and senders the
// RUNNING relay holds, never the file on disk (§14.5). No credential is in it.
type LiveConfig struct {
	SHA256   string   `json:"sha256"`
	LoadedAt string   `json:"loaded_at"`
	Upstream Upstream `json:"upstream"`
	Limits   Limits   `json:"limits"`
	Tenants  []Tenant `json:"tenants"`
}

// Manager serves the loaded config and the per-tenant counters to one source
// address. It is read-only: there is no endpoint that changes anything, so the
// only way to change what the relay enforces is the config the control plane
// renders and a SIGHUP.
type Manager struct {
	srv      *Server
	allow    netip.Addr
	loadedAt func() time.Time
}

// NewManager builds the manager handler.
func NewManager(srv *Server, allow netip.Addr, loadedAt func() time.Time) *Manager {

	return &Manager{srv: srv, allow: allow.Unmap(), loadedAt: loadedAt}
}

func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	src, perr := netip.ParseAddr(host)
	if err != nil || perr != nil || src.Unmap() != m.allow {

		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {

		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {

	case "/config":
		l := m.srv.Loaded()
		_ = json.NewEncoder(w).Encode(LiveConfig{
			SHA256: l.SHA256, LoadedAt: m.loadedAt().UTC().Format(time.RFC3339),
			Upstream: l.Upstream, Limits: l.Limits, Tenants: l.Tenants,
		})
	case "/stats":
		_ = json.NewEncoder(w).Encode(m.srv.Stats())
	default:
		http.NotFound(w, r)
	}
}
