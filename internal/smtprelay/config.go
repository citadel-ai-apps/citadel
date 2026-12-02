// Package smtprelay is the platform's outbound mail relay (design §9.7, D5).
//
// A tenant's PocketBase cannot reach any SMTP server: its container has no
// route out, and on the egress network a per-tenant DROP sits under the
// grant-backed accepts. The one SMTP destination a tenant with an approved
// smtp_relay grant may reach is this relay, which:
//
//   - identifies the tenant by its source address on the egress network, the
//     same way the egress proxy does — there is no tenant credential to steal;
//   - admits only the senders the tenant holds active grants for, on the
//     envelope AND on the From:/Sender: headers;
//   - caps recipients per message, message size, and recipients per hour;
//   - forwards to the one upstream the platform configured, authenticating
//     with credentials the tenant never sees.
//
// The relay keeps no queue. A message is accepted only once the upstream has
// accepted it, so the tenant's mailer sees the upstream's verdict and nothing
// is ever held on the platform's disk.
//
// The package carries no platform dependency beyond pkgvalidate's sender
// matcher: it is compiled into a FROM-scratch image of its own
// (images/smtp-relay) and runs on runc as a platform container.
package smtprelay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// File names inside the relay's config directory. The directory is mounted,
// not the files: an atomic rewrite swaps the inode, and a file bind mount
// would keep serving the old one (§9.4, the Squid constraint).
const (
	ConfigName   = "relay.json"
	PasswordName = "upstream.secret"
)

// TLS modes for the upstream connection.
const (
	TLSStartTLS = "starttls"
	TLSImplicit = "implicit"
	// TLSNone is for test sinks only. The control plane refuses to render it
	// unless the platform runs in development mode.
	TLSNone = "none"
)

// Config is relay.json, rendered by the control plane (internal/smtpctl).
type Config struct {
	// Hostname is what the relay names itself in its greeting and EHLO.
	Hostname string `json:"hostname"`

	// Listen is the tenant-facing SMTP address, ":2525".
	Listen string `json:"listen"`

	// ManagerListen serves the loaded config and counters; ManagerAllow is
	// the one source address allowed to read it (the host's address on the
	// egress bridge, as for Squid's manager).
	ManagerListen string `json:"manager_listen"`
	ManagerAllow  string `json:"manager_allow"`

	Upstream Upstream `json:"upstream"`
	Limits   Limits   `json:"limits"`
	Tenants  []Tenant `json:"tenants"`
}

// Upstream is the platform's one outbound SMTP service. The password is not
// here: it is read from PasswordName beside the config, so the rendered JSON
// (which the manager serves back) never carries it.
type Upstream struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TLS      string `json:"tls"`
	Username string `json:"username,omitempty"`
}

// Limits apply per tenant.
type Limits struct {
	// RecipientsPerHour is the sliding-hour cap. It counts recipients, not
	// messages: one message to fifty addresses is fifty mails to a spam
	// filter.
	RecipientsPerHour int   `json:"recipients_per_hour"`
	MaxRecipients     int   `json:"max_recipients"`
	MaxMessageBytes   int64 `json:"max_message_bytes"`
	// MaxConnsPerTenant bounds concurrent sessions from one source.
	MaxConnsPerTenant int `json:"max_conns_per_tenant"`
}

// Tenant is one source address and what it may send as.
type Tenant struct {
	TenantID string   `json:"tenant_id"`
	IP       string   `json:"ip"`
	Senders  []string `json:"senders"`
	GrantIDs []string `json:"grant_ids"`
}

// Loaded is a parsed config plus what was derived from it.
type Loaded struct {
	Config
	Password string
	// SHA256 is the digest of relay.json as read, so the control plane can
	// tell which render the running relay holds.
	SHA256 string
	byIP   map[netip.Addr]*Tenant
}

// Lookup finds the tenant behind a source address.
func (l *Loaded) Lookup(ip netip.Addr) (*Tenant, bool) {

	t, ok := l.byIP[ip.Unmap()]
	return t, ok
}

// Load reads and validates the config directory.
func Load(dir string) (*Loaded, error) {

	raw, err := os.ReadFile(filepath.Join(dir, ConfigName))
	if err != nil {

		return nil, err
	}
	l, err := Parse(raw)
	if err != nil {

		return nil, err
	}
	if l.Upstream.Username != "" {

		pw, err := os.ReadFile(filepath.Join(dir, PasswordName))
		if err != nil {

			return nil, fmt.Errorf("smtprelay: upstream username is set but the password cannot be read: %w", err)
		}
		l.Password = strings.TrimRight(string(pw), "\r\n")
	}
	return l, nil
}

// Parse validates relay.json bytes.
func Parse(raw []byte) (*Loaded, error) {

	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {

		return nil, fmt.Errorf("smtprelay: %s does not parse: %w", ConfigName, err)
	}
	if c.Hostname == "" || c.Listen == "" {

		return nil, fmt.Errorf("smtprelay: hostname and listen are required")
	}
	if c.ManagerListen != "" {

		if _, err := netip.ParseAddr(c.ManagerAllow); err != nil {

			return nil, fmt.Errorf("smtprelay: manager_allow must be an address: %w", err)
		}
	}
	switch c.Upstream.TLS {

	case TLSStartTLS, TLSImplicit, TLSNone:
	default:
		return nil, fmt.Errorf("smtprelay: upstream tls %q is not starttls, implicit or none", c.Upstream.TLS)
	}
	if c.Upstream.Host == "" || c.Upstream.Port <= 0 || c.Upstream.Port > 65535 {

		return nil, fmt.Errorf("smtprelay: upstream host and port are required")
	}
	if c.Upstream.TLS == TLSNone && c.Upstream.Username != "" {

		return nil, fmt.Errorf("smtprelay: refusing to send upstream credentials without TLS")
	}
	if c.Limits.RecipientsPerHour <= 0 || c.Limits.MaxRecipients <= 0 || c.Limits.MaxMessageBytes <= 0 {

		return nil, fmt.Errorf("smtprelay: every limit must be positive")
	}
	if c.Limits.MaxConnsPerTenant <= 0 {

		c.Limits.MaxConnsPerTenant = 4
	}

	l := &Loaded{Config: c, byIP: make(map[netip.Addr]*Tenant, len(c.Tenants))}
	sum := sha256.Sum256(raw)
	l.SHA256 = hex.EncodeToString(sum[:])
	for i := range l.Tenants {

		t := &l.Tenants[i]
		ip, err := netip.ParseAddr(t.IP)
		if err != nil {

			return nil, fmt.Errorf("smtprelay: tenant %s: ip: %w", t.TenantID, err)
		}
		if _, dup := l.byIP[ip]; dup {

			return nil, fmt.Errorf("smtprelay: address %s is listed twice", ip)
		}
		if t.TenantID == "" || len(t.Senders) == 0 {

			return nil, fmt.Errorf("smtprelay: tenant at %s needs an id and at least one sender", ip)
		}
		for j, s := range t.Senders {

			t.Senders[j] = strings.ToLower(s)
		}
		sort.Strings(t.Senders)
		l.byIP[ip] = t
	}
	return l, nil
}
