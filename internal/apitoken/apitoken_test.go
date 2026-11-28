package apitoken_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/citadel-ai-apps/citadel/internal/apitoken"
	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

type fixture struct {
	db    *store.DB
	ident *identity.Service
	svc   *apitoken.Service
}

func newFixture(t *testing.T) fixture {

	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {

		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	audit := auditlog.New()
	ident := identity.New(db.Reader(), audit)
	if err := db.Tx(ctx, func(tx bun.Tx) error {

		for _, id := range []string{"alice", "bob"} {

			if _, err := ident.Create(ctx, tx, identity.Platform(), identity.CreateOptions{ID: id}); err != nil {

				return err
			}
		}
		return nil
	}); err != nil {

		t.Fatal(err)
	}
	return fixture{db: db, ident: ident, svc: apitoken.New(db, audit)}
}

func (f fixture) principal(t *testing.T, id string) identity.Principal {

	t.Helper()
	p, err := f.ident.Get(context.Background(), id)
	if err != nil {

		t.Fatal(err)
	}
	return p
}

func TestMintRefusesThePlatformAndInactivePrincipals(t *testing.T) {

	f := newFixture(t)
	ctx := context.Background()
	alice := identity.Actor{ID: "person:alice", Kind: identity.KindPerson}

	if _, _, err := f.svc.Mint(ctx, alice, f.principal(t, identity.PlatformPrincipal), "x", time.Hour); !errors.Is(err, apitoken.ErrRefused) {

		t.Errorf("platform: err = %v, want ErrRefused", err)
	}
	if err := f.db.Tx(ctx, func(tx bun.Tx) error {

		return f.ident.Suspend(ctx, tx, identity.Platform(), "person:bob", false)
	}); err != nil {

		t.Fatal(err)
	}
	if _, _, err := f.svc.Mint(ctx, alice, f.principal(t, "person:bob"), "x", time.Hour); !errors.Is(err, apitoken.ErrRefused) {

		t.Errorf("suspended: err = %v, want ErrRefused", err)
	}
	if _, _, err := f.svc.Mint(ctx, alice, f.principal(t, "person:alice"), "x", 0); !errors.Is(err, apitoken.ErrInvalid) {

		t.Errorf("no lifetime: err = %v, want ErrInvalid", err)
	}
	rows, _ := store.ListTokens(ctx, f.db.Reader(), "")
	if len(rows) != 0 {

		t.Errorf("refused mints wrote %d rows", len(rows))
	}
}

func TestRevokeWithAnOwnerOnlyTouchesTheirTokens(t *testing.T) {

	f := newFixture(t)
	ctx := context.Background()
	alice := identity.Actor{ID: "person:alice", Kind: identity.KindPerson}
	bob := identity.Actor{ID: "person:bob", Kind: identity.KindPerson}

	row, _, err := f.svc.Mint(ctx, alice, f.principal(t, "person:alice"), "laptop", time.Hour)
	if err != nil {

		t.Fatal(err)
	}
	if _, err := f.svc.Revoke(ctx, bob, row.ID, bob.ID); !errors.Is(err, store.ErrTokenNotFound) {

		t.Errorf("bob revoking alice's token: err = %v, want ErrTokenNotFound", err)
	}
	if got, _ := store.TokenByID(ctx, f.db.Reader(), row.ID); got.RevokedAt != nil {

		t.Fatal("bob revoked alice's token")
	}
	// The operator's door passes no owner.
	if _, err := f.svc.Revoke(ctx, identity.Platform(), row.ID, ""); err != nil {

		t.Fatalf("operator revoke: %v", err)
	}
	if got, _ := store.TokenByID(ctx, f.db.Reader(), row.ID); got.RevokedBy != identity.PlatformPrincipal {

		t.Errorf("revoked_by = %q", got.RevokedBy)
	}
}
