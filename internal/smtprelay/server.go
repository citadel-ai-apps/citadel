package smtprelay

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Session bounds. A tenant holding a connection open is a tenant holding one of
// its few slots; nothing legitimate needs longer.
const (
	commandTimeout = 2 * time.Minute
	sessionTimeout = 10 * time.Minute
	maxLineBytes   = 1000 // RFC 5321 §4.5.3.1.6, CRLF included
	maxConnsTotal  = 256
)

// Refusal reasons, counted per tenant and served by the manager. They are the
// vocabulary the portal shows a tenant, so they are stable strings.
const (
	ReasonUnknownSource = "unknown_source"
	ReasonSender        = "sender_not_granted"
	ReasonHeaderFrom    = "header_from_not_granted"
	ReasonRecipients    = "too_many_recipients"
	ReasonSize          = "message_too_large"
	ReasonRate          = "rate_limited"
	ReasonConns         = "too_many_connections"
	ReasonMalformed     = "malformed_message"
	ReasonUpstream      = "upstream_refused"
)

// Sender delivers one accepted message upstream.
type Sender interface {
	Send(ctx context.Context, up Upstream, password, hostname, from string, rcpts []string, msg []byte) error
}

// Server is the relay.
type Server struct {
	cfg    atomic.Pointer[Loaded]
	sender Sender
	log    *slog.Logger
	now    func() time.Time

	mu    sync.Mutex
	conns map[string]int // tenant id → open sessions
	total int
	rate  *rateLimiter
	stats map[string]*TenantStats
}

// TenantStats is what the manager reports per tenant.
type TenantStats struct {
	Sent          int            `json:"sent"`
	Recipients    int            `json:"recipients"`
	Refused       map[string]int `json:"refused,omitempty"`
	LastRefusedAt *time.Time     `json:"last_refused_at,omitempty"`
	LastRefusal   string         `json:"last_refusal,omitempty"`
}

// NewServer builds a relay around a loaded config.
func NewServer(l *Loaded, s Sender, log *slog.Logger) *Server {

	if log == nil {

		log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	srv := &Server{
		sender: s, log: log, now: time.Now,
		conns: map[string]int{}, rate: newRateLimiter(), stats: map[string]*TenantStats{},
	}
	srv.cfg.Store(l)
	return srv
}

// Reload swaps in a new config. Sessions already open keep the config they
// started with for their current transaction; the next MAIL sees the new one.
func (s *Server) Reload(l *Loaded) { s.cfg.Store(l) }

// Loaded returns the config in force.
func (s *Server) Loaded() *Loaded { return s.cfg.Load() }

// Stats returns a copy of the per-tenant counters.
func (s *Server) Stats() map[string]TenantStats {

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]TenantStats, len(s.stats))
	for id, st := range s.stats {

		c := *st
		c.Refused = make(map[string]int, len(st.Refused))
		for k, v := range st.Refused {

			c.Refused[k] = v
		}
		out[id] = c
	}
	return out
}

// Serve accepts sessions until the listener closes.
func (s *Server) Serve(ln net.Listener) error {

	for {

		c, err := ln.Accept()
		if err != nil {

			if errors.Is(err, net.ErrClosed) {

				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {

				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {

	defer c.Close()
	_ = c.SetDeadline(s.now().Add(sessionTimeout))

	w := bufio.NewWriter(c)
	reply := func(code int, msg string) {

		fmt.Fprintf(w, "%d %s\r\n", code, msg)
		_ = w.Flush()
	}

	l := s.cfg.Load()
	src, ok := sourceAddr(c.RemoteAddr())
	var tenant *Tenant
	if ok {

		tenant, ok = l.Lookup(src)
	}
	if !ok {

		// The netfilter accept is per grant, so an unknown source here is a
		// rule with no config behind it, or a config that lags a revocation.
		// Either way: refuse, and say nothing about who is allowed.
		s.log.Warn("refused", "reason", ReasonUnknownSource, "src", c.RemoteAddr().String())
		reply(554, "5.7.1 this address may not use the relay")
		return
	}
	if !s.acquire(tenant.TenantID) {

		s.refuse(tenant.TenantID, ReasonConns, "")
		reply(421, "4.7.0 too many connections from this tenant, try again later")
		return
	}
	defer s.release(tenant.TenantID)

	sess := &session{srv: s, tenantID: tenant.TenantID, src: src, r: bufio.NewReaderSize(c, 4096), w: w, conn: c}
	sess.run(l.Hostname)
}

func sourceAddr(a net.Addr) (netip.Addr, bool) {

	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {

		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func (s *Server) acquire(tenantID string) bool {

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxConnsTotal || s.conns[tenantID] >= s.cfg.Load().Limits.MaxConnsPerTenant {

		return false
	}
	s.conns[tenantID]++
	s.total++
	return true
}

func (s *Server) release(tenantID string) {

	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[tenantID]--
	s.total--
	if s.conns[tenantID] <= 0 {

		delete(s.conns, tenantID)
	}
}

func (s *Server) statsFor(tenantID string) *TenantStats {

	st, ok := s.stats[tenantID]
	if !ok {

		st = &TenantStats{Refused: map[string]int{}}
		s.stats[tenantID] = st
	}
	return st
}

func (s *Server) refuse(tenantID, reason, detail string) {

	now := s.now().UTC()
	s.mu.Lock()
	st := s.statsFor(tenantID)
	st.Refused[reason]++
	st.LastRefusedAt = &now
	st.LastRefusal = reason
	s.mu.Unlock()
	s.log.Info("refused", "tenant", tenantID, "reason", reason, "detail", detail)
}

func (s *Server) delivered(tenantID, from string, rcpts, size int) {

	s.mu.Lock()
	st := s.statsFor(tenantID)
	st.Sent++
	st.Recipients += rcpts
	s.mu.Unlock()
	s.log.Info("sent", "tenant", tenantID, "from", from, "recipients", rcpts, "bytes", size)
}

// rateLimiter is a per-tenant sliding hour of recipient counts. In memory:
// a relay restart resets it, which is accepted (§9.7) — a restart is rare and
// audited, and the upstream applies its own account-wide limits.
type rateLimiter struct {
	mu     sync.Mutex
	events map[string][]rateEvent
}

type rateEvent struct {
	at time.Time
	n  int
}

func newRateLimiter() *rateLimiter { return &rateLimiter{events: map[string][]rateEvent{}} }

// reserve records n recipients for the tenant if that keeps it within limit.
// A reservation is not given back when the upstream refuses: attempts count,
// so a tenant cannot probe the upstream at an unlimited rate.
func (r *rateLimiter) reserve(tenantID string, n, limit int, now time.Time) bool {

	r.mu.Lock()
	defer r.mu.Unlock()
	cut := now.Add(-time.Hour)
	ev := r.events[tenantID]
	i := sort.Search(len(ev), func(i int) bool { return ev[i].at.After(cut) })
	ev = ev[i:]
	used := 0
	for _, e := range ev {

		used += e.n
	}
	if used+n > limit {

		r.events[tenantID] = ev
		return false
	}
	r.events[tenantID] = append(ev, rateEvent{at: now, n: n})
	return true
}
