package portal

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/citadel-ai-apps/citadel/internal/apitoken"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

// Self-service API tokens: a signed-in person creates, lists and revokes their
// own. The operator keeps `citadel token` on the host for service accounts and
// for revoking anyone's token.
//
// Only over a portal session, never over a bearer token: a token that could
// mint a token could outlive its own expiry and its own revocation.

// errTokensArePersonal answers the shared platform login, which cannot hold a
// token (apitoken.ErrRefused) and has no tokens of its own to list.
var errTokensArePersonal = fmt.Errorf("%w: API tokens are personal; for a service account, the operator runs `citadel token create` on the host", identity.ErrForbidden)

type tokenRow struct {
	Token store.APIToken
	State string
}

type tokensView struct {
	Tokens []tokenRow
	// MaxDays is token_ttl in whole days: the default and the cap. Zero means
	// token_ttl is under a day, and every token gets exactly token_ttl.
	MaxDays int
	MaxName int
	// Created and Secret are set only on the response to the create POST: the
	// one time the secret is shown.
	Created *store.APIToken
	Secret  string
}

func (s *Server) maxTokenDays() int {

	return int(s.cfg.TokenTTL.D() / (24 * time.Hour))
}

func (s *Server) tokensView(req *http.Request, actorID string) (tokensView, error) {

	rows, err := store.ListTokens(req.Context(), s.db.Reader(), actorID)
	if err != nil {

		return tokensView{}, err
	}
	now := time.Now().UTC()
	out := make([]tokenRow, 0, len(rows))
	for _, t := range rows {

		state := "active"
		switch {

		case t.RevokedAt != nil:
			state = "revoked"
		case !now.Before(t.ExpiresAt):
			state = "expired"
		}
		out = append(out, tokenRow{Token: t, State: state})
	}
	return tokensView{Tokens: out, MaxDays: s.maxTokenDays(), MaxName: apitoken.MaxNameLen}, nil
}

func (s *Server) tokensPage(w http.ResponseWriter, req *http.Request) {

	sess := current(req.Context())
	if sess.actor.Kind != identity.KindPerson {

		http.Error(w, errTokensArePersonal.Error(), http.StatusForbidden)
		return
	}
	view, err := s.tokensView(req, sess.actor.ID)
	if err != nil {

		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, req, "tokens.html", "API tokens", view)
}

// tokenTTL reads the requested lifetime: whole days, at least one, at most
// token_ttl. Blank means the cap.
func (s *Server) tokenTTL(raw string) (time.Duration, error) {

	maxDays := s.maxTokenDays()
	raw = strings.TrimSpace(raw)
	if maxDays == 0 || raw == "" {

		return s.cfg.TokenTTL.D(), nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > maxDays {

		return 0, fmt.Errorf("%w: the lifetime is a whole number of days, from 1 to %d", apitoken.ErrInvalid, maxDays)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func (s *Server) createToken(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	sess := current(ctx)
	if sess.actor.Kind != identity.KindPerson {

		http.Error(w, errTokensArePersonal.Error(), http.StatusForbidden)
		return
	}
	const to = "/tokens"
	ttl, err := s.tokenTTL(req.PostFormValue("days"))
	if err != nil {

		back(w, req, to, "", err)
		return
	}
	p, err := s.ident.Get(ctx, sess.actor.ID)
	if err != nil {

		back(w, req, to, "", err)
		return
	}
	row, secret, err := s.tokens.Mint(ctx, sess.actor, p, req.PostFormValue("name"), ttl)
	if err != nil {

		back(w, req, to, "", err)
		return
	}
	view, err := s.tokensView(req, sess.actor.ID)
	if err != nil {

		// The token exists; the list failing must not swallow its only showing.
		s.log.Error("cannot list tokens after creating one", "principal", sess.actor.ID, "err", err)
	}
	view.MaxDays, view.MaxName = s.maxTokenDays(), apitoken.MaxNameLen
	view.Created, view.Secret = &row, secret
	// Rendered, not redirected: a redirect would carry the secret in a URL,
	// into history and logs. no-store keeps it out of the cache and off the
	// back button.
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, req, "tokens.html", "API tokens", view)
}

func (s *Server) revokeToken(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	sess := current(ctx)
	if sess.actor.Kind != identity.KindPerson {

		http.Error(w, errTokensArePersonal.Error(), http.StatusForbidden)
		return
	}
	const to = "/tokens"
	// Scoped to the signed-in person: anyone else's token reads as unknown.
	row, err := s.tokens.Revoke(ctx, sess.actor, mux.Vars(req)["tid"], sess.actor.ID)
	if err != nil {

		if errors.Is(err, store.ErrTokenNotFound) {

			err = errors.New("no such active token of yours")
		}
		back(w, req, to, "", err)
		return
	}
	back(w, req, to, "revoked "+row.Name+"; anything still using it is refused from now on", nil)
}
