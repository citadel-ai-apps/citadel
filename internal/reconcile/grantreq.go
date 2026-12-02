package reconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/grantpolicy"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

var (
	// ErrNeverGrantable is a Tier-0 request.
	ErrNeverGrantable = errors.New("reconcile: never grantable")
	// ErrBreakGlassDoor is a Tier-3 kind asked for as an ordinary grant.
	ErrBreakGlassDoor = errors.New("reconcile: break-glass is never an ordinary grant")
)

// RequestGrant files one capability request outside the manifest path: the
// API's POST /tenants/{id}/grants and the portal's "request a sender" form
// share it, so the two doors cannot classify, record or notify differently.
// A plain function over its dependencies rather than a Reconciler method: it
// touches no host state, only the grant table, the audit chain and the queue.
func RequestGrant(ctx context.Context, db *store.DB, audit *auditlog.Logger, appsDomain string,
	actor identity.Actor, t store.Tenant, kind, subject, justification string) (store.Grant, grantpolicy.Decision, error) {

	if t.FrozenReason != "" {

		return store.Grant{}, grantpolicy.Decision{}, fmt.Errorf("%w: %s", ErrFrozen, t.FrozenReason)
	}
	refused, err := store.SubjectWasRefused(ctx, db.Reader(), t.ID, kind, subject)
	if err != nil {

		return store.Grant{}, grantpolicy.Decision{}, err
	}
	d := grantpolicy.Classify(
		grantpolicy.Request{Kind: kind, Subject: subject},
		grantpolicy.TenantContext{PlatformDomains: []string{appsDomain}, PreviouslyRefused: refused})
	if d.Tier == grantpolicy.TierDenied {

		return store.Grant{}, d, fmt.Errorf("%w: %s", ErrNeverGrantable, d.Reason)
	}
	// Tier 3 is break-glass, and break-glass has exactly one door: the
	// operator endpoint that time-boxes it, notifies the tenant and a second
	// operator, and enforces review (§14.3). A Tier-3 row created here would
	// be pending, and an ordinary approval could then open it for days with
	// none of that.
	if d.Tier == grantpolicy.TierBreakGlass {

		return store.Grant{}, d, fmt.Errorf(
			"%w: %s is break-glass; a named operator opens it with `citadel breakglass` or from the portal", ErrBreakGlassDoor, kind)
	}

	now := time.Now().UTC()
	g := store.Grant{
		ID:            store.NewID("g"),
		TenantID:      t.ID,
		Kind:          kind,
		Direction:     grantpolicy.Direction(kind),
		Subject:       subject,
		Tier:          d.Tier,
		Decision:      grantpolicy.DecisionFor(d.Tier),
		RequestedBy:   actor.ID,
		RequestedAt:   now,
		PolicyVersion: d.PolicyVersion,
		Justification: justification,
		ExpiresAt:     now.Add(d.TTL),
	}
	action := auditlog.ActionGrantRequested
	if g.Decision == store.DecisionAutoApproved {

		g.DecidedBy = identity.PlatformPrincipal
		g.DecidedAt = &now
		action = auditlog.ActionGrantAutoApproved
	}
	err = db.Tx(ctx, func(tx bun.Tx) error {

		if err := store.InsertGrant(ctx, tx, g); err != nil {

			return err
		}
		if _, err := audit.Append(ctx, tx, auditlog.Event{
			ActorID: actor.ID, ActorKind: actor.Kind, TenantID: t.ID,
			Action:     action,
			SubjectRef: "grant/" + g.ID,
			Detail: map[string]any{
				"kind": g.Kind, "subject": g.Subject, "tier": g.Tier,
				"decision": g.Decision, "policy_version": g.PolicyVersion,
			},
		}); err != nil {

			return err
		}
		if g.Decision != store.DecisionPending {

			return nil
		}
		// A Tier-2 request that only appears in a queue somebody has to
		// remember to open is a request that ages. The queue is the operator's
		// working surface; this is what puts it in front of them.
		return store.Notify(ctx, tx, store.Notification{
			TenantID: t.ID, Audience: store.AudienceOperator,
			Kind: store.NotifyGrantPending, SubjectRef: "grant/" + g.ID,
			Body: fmt.Sprintf("%s requests %s access to %s. %s",
				t.Slug, g.Kind, g.Subject, d.Reason),
		})
	})
	if err != nil {

		return store.Grant{}, d, err
	}
	return g, d, nil
}
