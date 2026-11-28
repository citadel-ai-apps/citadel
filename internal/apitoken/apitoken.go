// Package apitoken mints and revokes API tokens (design §14.2).
//
// The admin API (over the unix socket, for any principal) and the portal (for
// the signed-in person's own tokens) both go through here, so the rules cannot
// drift between the two doors:
//
//   - the platform principal never holds a token: requireCap exempts it, so a
//     platform bearer would be every role on every tenant over TCP;
//   - only an active principal holds one;
//   - every token has a name, because the name is how someone knows what to
//     revoke, and every token expires;
//   - the secret exists once, in the return value, and never in the audit row.
//
// What lifetime a caller may ask for is the caller's to decide: the operator is
// not capped, a person minting their own token is capped by token_ttl.
package apitoken

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"

	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/authn"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

// MaxNameLen bounds a token's name, in characters. The name goes into the
// audit detail, which refuses a value over 512 encoded bytes; JSON escapes
// <, > and & as six bytes each, so 80 characters always fit and 100 did not.
const MaxNameLen = 80

var (
	// ErrInvalid is a malformed request: no name, a name too long, no lifetime.
	ErrInvalid = errors.New("apitoken: invalid request")
	// ErrRefused is a well-formed request for a principal that cannot hold a
	// token: the platform, or one that is not active.
	ErrRefused = errors.New("apitoken: principal cannot hold a token")
)

// Service mints and revokes tokens.
type Service struct {
	db    *store.DB
	audit *auditlog.Logger
}

// New returns a Service.
func New(db *store.DB, audit *auditlog.Logger) *Service {

	return &Service{db: db, audit: audit}
}

// Mint creates a token for p, acting as actor, and returns the row and the
// plaintext secret. The secret is not stored anywhere: this is the only time it
// exists outside the caller's memory.
func (s *Service) Mint(ctx context.Context, actor identity.Actor, p identity.Principal, name string, ttl time.Duration) (store.APIToken, string, error) {

	if p.Kind == identity.KindPlatform {

		return store.APIToken{}, "", fmt.Errorf("%w: the platform principal cannot hold a token", ErrRefused)
	}
	if p.Status != identity.StatusActive {

		return store.APIToken{}, "", fmt.Errorf("%w: %s is %s", ErrRefused, p.ID, p.Status)
	}
	name = strings.TrimSpace(name)
	if name == "" {

		return store.APIToken{}, "", fmt.Errorf("%w: a token needs a name; it is how you know what to revoke", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > MaxNameLen {

		return store.APIToken{}, "", fmt.Errorf("%w: a token name is at most %d characters", ErrInvalid, MaxNameLen)
	}
	if strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {

		return store.APIToken{}, "", fmt.Errorf("%w: a token name is one line of printable text", ErrInvalid)
	}
	if ttl <= 0 {

		return store.APIToken{}, "", fmt.Errorf("%w: a token needs a lifetime; every token expires", ErrInvalid)
	}

	now := time.Now().UTC()
	row := store.APIToken{
		ID:          store.NewID("tk"),
		PrincipalID: p.ID,
		Name:        name,
		CreatedBy:   actor.ID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	plaintext, hash := authn.NewToken(row.ID)
	row.Hash = hash

	err := s.db.Tx(ctx, func(tx bun.Tx) error {

		if err := store.InsertToken(ctx, tx, row); err != nil {

			return err
		}
		// No secret in the detail: audit rows outlive tenant data and hold
		// references, never values (§14.4). The token id is the reference.
		_, err := s.audit.Append(ctx, tx, auditlog.Event{
			ActorID: actor.ID, ActorKind: actor.Kind,
			Action:     auditlog.ActionTokenCreated,
			SubjectRef: "api_token/" + row.ID,
			Detail: map[string]any{
				"principal": row.PrincipalID, "name": row.Name,
				"expires_at":   row.ExpiresAt.Format(time.RFC3339),
				"self_service": actor.ID == row.PrincipalID,
			},
		})
		return err
	})
	if err != nil {

		return store.APIToken{}, "", err
	}
	return row, plaintext, nil
}

// Revoke withdraws token id, acting as actor.
//
// A non-empty owner restricts the revocation to that principal's tokens, and
// answers someone else's token exactly like an unknown one: confirming that a
// token id exists is itself information. The operator passes "".
func (s *Service) Revoke(ctx context.Context, actor identity.Actor, id, owner string) (store.APIToken, error) {

	row, err := store.TokenByID(ctx, s.db.Reader(), id)
	if err != nil {

		return store.APIToken{}, err
	}
	if owner != "" && row.PrincipalID != owner {

		return store.APIToken{}, fmt.Errorf("%w: %s", store.ErrTokenNotFound, id)
	}
	err = s.db.Tx(ctx, func(tx bun.Tx) error {

		if err := store.RevokeToken(ctx, tx, id, actor.ID); err != nil {

			return err
		}
		_, err := s.audit.Append(ctx, tx, auditlog.Event{
			ActorID: actor.ID, ActorKind: actor.Kind,
			Action:     auditlog.ActionTokenRevoked,
			SubjectRef: "api_token/" + id,
			Detail: map[string]any{
				"principal": row.PrincipalID, "name": row.Name,
				"self_service": actor.ID == row.PrincipalID,
			},
		})
		return err
	})
	if err != nil {

		return store.APIToken{}, err
	}
	return row, nil
}
