package reconcile

import (
	"context"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/config"
	"github.com/citadel-ai-apps/citadel/internal/smtpctl"
	"github.com/citadel-ai-apps/citadel/internal/smtprelay"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

// MailStatus is one tenant's view of the platform mail relay (§9.7): whether
// it is on, what to enter in PocketBase to use it, the senders the tenant has
// asked for and their state, and what the RUNNING relay has done for it.
type MailStatus struct {
	Enabled bool `json:"enabled"`
	// Host and Port go in PocketBase's /_/ → Settings → Mail: SMTP server,
	// no username or password, TLS off. The relay identifies the tenant by
	// address; a credential inside a container running hostile code would be
	// one more secret to steal.
	Host              string       `json:"host,omitempty"`
	Port              int          `json:"port,omitempty"`
	RecipientsPerHour int          `json:"recipients_per_hour,omitempty"`
	MaxRecipients     int          `json:"max_recipients,omitempty"`
	MaxMessageBytes   int64        `json:"max_message_bytes,omitempty"`
	Senders           []MailSender `json:"senders"`
	// Relay is nil when the relay could not be asked, which is not the same as
	// "nothing sent".
	Relay *smtprelay.TenantStats `json:"relay,omitempty"`
}

// MailSender is one requested sender and its newest grant.
type MailSender struct {
	Sender    string    `json:"sender"`
	State     string    `json:"state"`
	Reason    string    `json:"reason,omitempty"`
	GrantID   string    `json:"grant_id"`
	Tier      int       `json:"tier"`
	ExpiresAt time.Time `json:"expires_at"`
}

// TenantMailStatus assembles MailStatus. r may be nil (no relay counters).
func TenantMailStatus(ctx context.Context, cfg config.Config, db *store.DB, r *Reconciler, tenantID string) (MailStatus, error) {

	st := MailStatus{Senders: []MailSender{}}
	if host, port, ok := smtpctl.Settings(cfg); ok {

		st.Enabled, st.Host, st.Port = true, host, port
		st.RecipientsPerHour = cfg.SMTPRelay.RecipientsPerHour
		st.MaxRecipients = cfg.SMTPRelay.MaxRecipients
		st.MaxMessageBytes = cfg.SMTPRelay.MaxMessageBytes
	}
	grants, err := store.ListGrants(ctx, db.Reader(), store.GrantFilter{TenantID: tenantID, Kind: store.GrantSMTPRelay})
	if err != nil {

		return st, err
	}
	now := time.Now().UTC()
	seen := map[string]bool{}
	for _, g := range grants {

		if seen[g.Subject] {

			continue // newest row per subject wins; ListGrants is newest first
		}
		seen[g.Subject] = true
		st.Senders = append(st.Senders, MailSender{
			Sender: g.Subject, State: g.State(now), Reason: g.Justification,
			GrantID: g.ID, Tier: g.Tier, ExpiresAt: g.ExpiresAt,
		})
	}
	if st.Enabled && r != nil && r.smtp != nil {

		if stats, err := r.smtp.Stats(ctx); err == nil {

			s := stats[tenantID]
			st.Relay = &s
		}
	}
	return st, nil
}
