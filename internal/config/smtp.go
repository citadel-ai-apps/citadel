package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// SMTPRelay is the platform's one upstream mail service and the relay that
// fronts it (design §9.7, D5). Tenants never see any of it: a tenant with an
// approved smtp_relay grant points its PocketBase at the relay, and the relay
// signs in upstream with these credentials.
//
// An empty UpstreamHost turns the relay off. smtp_relay grants are then still
// requested, decided and expiring, and the attestation reports them as
// recorded but not enforced, as before D5 was decided.
type SMTPRelay struct {
	UpstreamHost string `json:"upstream_host"`
	UpstreamPort int    `json:"upstream_port"`
	// UpstreamTLS is starttls (required, never opportunistic) or implicit.
	UpstreamTLS      string `json:"upstream_tls"`
	UpstreamUsername string `json:"upstream_username"`
	// UpstreamPasswordFile holds the password and nothing else. Defaults to
	// <pb_root>/control/smtp-upstream.secret; it must not be group- or
	// world-readable.
	UpstreamPasswordFile string `json:"upstream_password_file"`
	// UpstreamAllowPrivate admits an upstream at a private or loopback address
	// and the plaintext "none" TLS mode. For the test suites' capture sink
	// only: Load warns whenever it is set.
	UpstreamAllowPrivate bool `json:"upstream_allow_private"`

	RecipientsPerHour int   `json:"recipients_per_hour"`
	MaxRecipients     int   `json:"max_recipients"`
	MaxMessageBytes   int64 `json:"max_message_bytes"`
	MaxConnsPerTenant int   `json:"max_conns_per_tenant"`

	// ListenPort is what tenants dial; ManagerPort serves the loaded config to
	// the host only (as Squid's manager does, §9.4). Both above 1024: the relay
	// runs as a non-root UID with no capability added.
	ListenPort  int `json:"listen_port"`
	ManagerPort int `json:"manager_port"`

	Container   string `json:"container"`
	Image       string `json:"image"`
	DigestsFile string `json:"digests_file"`
}

func defaultSMTPRelay() SMTPRelay {

	return SMTPRelay{
		UpstreamPort:      587,
		UpstreamTLS:       "starttls",
		RecipientsPerHour: 100,
		MaxRecipients:     50,
		MaxMessageBytes:   10 << 20,
		MaxConnsPerTenant: 4,
		ListenPort:        2525,
		ManagerPort:       2526,
		Container:         "citadel-smtp",
		DigestsFile:       "images/smtp-relay/digests.txt",
	}
}

// SMTPRelayEnabled reports whether the platform relays tenant mail.
func (c Config) SMTPRelayEnabled() bool { return c.SMTPRelay.UpstreamHost != "" }

// SMTPDir is the relay's rendered config directory, mounted read-only.
func (c Config) SMTPDir() string { return filepath.Join(c.PBRoot, "smtp") }

// SMTPPasswordFile is where the upstream password is read from.
func (c Config) SMTPPasswordFile() string {

	if c.SMTPRelay.UpstreamPasswordFile != "" {

		return c.SMTPRelay.UpstreamPasswordFile
	}
	return filepath.Join(c.PBRoot, "control", "smtp-upstream.secret")
}

// resolveSMTPImage fills the relay image from its digests file. There is no
// fallback tag: a relay holds the platform's mail credentials, so it runs a
// pinned build or it does not run, and Validate says which command builds one.
func (c *Config) resolveSMTPImage() {

	if !c.SMTPRelayEnabled() || c.SMTPRelay.Image != "" {

		return
	}
	if ref, err := LatestDigest(c.SMTPRelay.DigestsFile, c.Arch); err == nil && ref != "" {

		c.SMTPRelay.Image = ref
	}
}

func (c Config) validateSMTPRelay() error {

	s := c.SMTPRelay
	if !c.SMTPRelayEnabled() {

		return nil
	}
	if s.Image == "" {

		return fmt.Errorf("smtp_relay is configured but no relay image is recorded for %s in %s; run `make relay-image`",
			c.Arch, s.DigestsFile)
	}
	if !IsDigestRef(s.Image) && !c.AllowUnpinnedImages {

		return fmt.Errorf("smtp_relay.image %q is not a digest reference", s.Image)
	}
	if strings.ContainsAny(s.UpstreamHost, "/:@ \t") {

		return fmt.Errorf("smtp_relay.upstream_host %q must be a hostname or address, not a URL", s.UpstreamHost)
	}
	if ip, err := netip.ParseAddr(s.UpstreamHost); err == nil && !s.UpstreamAllowPrivate {

		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {

			return fmt.Errorf("smtp_relay.upstream_host %s is in a range the relay can never reach (§9.5)", ip)
		}
	}
	if s.UpstreamPort <= 0 || s.UpstreamPort > 65535 {

		return fmt.Errorf("smtp_relay.upstream_port %d is not a port", s.UpstreamPort)
	}
	switch s.UpstreamTLS {

	case "starttls", "implicit":
	case "none":
		if !s.UpstreamAllowPrivate {

			return fmt.Errorf("smtp_relay.upstream_tls none is for test sinks only (needs upstream_allow_private)")
		}
		if s.UpstreamUsername != "" {

			return fmt.Errorf("smtp_relay: refusing to send upstream credentials without TLS")
		}
	default:
		return fmt.Errorf("smtp_relay.upstream_tls %q is not starttls or implicit", s.UpstreamTLS)
	}
	if s.RecipientsPerHour <= 0 || s.MaxRecipients <= 0 || s.MaxMessageBytes <= 0 || s.MaxConnsPerTenant <= 0 {

		return fmt.Errorf("smtp_relay limits must be positive")
	}
	for name, p := range map[string]int{"listen_port": s.ListenPort, "manager_port": s.ManagerPort} {

		if p <= 1024 || p > 65535 {

			return fmt.Errorf("smtp_relay.%s %d must be above 1024: the relay has no capability to bind below it", name, p)
		}
	}
	if s.ListenPort == s.ManagerPort {

		return fmt.Errorf("smtp_relay.listen_port and manager_port must differ")
	}
	if s.Container == "" {

		return fmt.Errorf("smtp_relay.container is required")
	}
	return nil
}
