package api

import (
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/uptrace/bun"

	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/authn"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

// CreateTokenRequest is POST /admin/tokens.
type CreateTokenRequest struct {
	Principal     string `json:"principal"`
	Name          string `json:"name"`
	ExpiresInDays int    `json:"expires_in_days,omitempty"`
}

// createToken mints an API token for a principal.
//
// The token is bound to a principal — for CI, a service_account — so a
// pipeline's deploy has a real actor in the audit log instead of an anonymous
// write nobody can attribute afterwards.
//
// This is the operator's door, for any principal and uncapped by token_ttl. A
// person mints their own from the portal (/tokens), capped; both go through
// internal/apitoken.
func (s *Server) createToken(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	actor, err := s.actor(ctx, req)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	var body CreateTokenRequest
	if err := decodeBody(req, &body); err != nil {

		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id, err := identity.Canonical(body.Principal)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	p, err := s.ident.Get(ctx, id)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	ttl := s.cfg.TokenTTL.D()
	if body.ExpiresInDays > 0 {

		ttl = time.Duration(body.ExpiresInDays) * 24 * time.Hour
	}
	row, plaintext, err := s.tokens.Mint(ctx, actor, p, body.Name, ttl)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	// The only time the secret exists outside the caller's memory.
	writeJSON(w, http.StatusCreated, map[string]any{"token": row, "secret": plaintext})
}

func (s *Server) listTokens(w http.ResponseWriter, req *http.Request) {

	rows, err := store.ListTokens(req.Context(), s.db.Reader(), req.URL.Query().Get("principal"))
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": rows})
}

func (s *Server) revokeToken(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	actor, err := s.actor(ctx, req)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	id := pathID(req)
	if _, err := s.tokens.Revoke(ctx, actor, id, ""); err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": id, "revoked": true})
}

// SetPasswordRequest is POST /admin/principals/{id}/password.
type SetPasswordRequest struct {
	Password string `json:"password"`
}

// setPassword sets a principal's portal password.
//
// An operator can set anyone's password — this is the bootstrap path, and the
// host root can read the database regardless (D15). What makes that acceptable
// is that it is audited with a named actor, exactly like every other action
// that crosses a trust boundary.
func (s *Server) setPassword(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	actor, err := s.actor(ctx, req)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	var body SetPasswordRequest
	if err := decodeBody(req, &body); err != nil {

		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id, err := identity.Canonical(mux.Vars(req)["id"])
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	p, err := s.ident.Get(ctx, id)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	hash, err := authn.HashPassword(body.Password)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	err = s.db.Tx(ctx, func(tx bun.Tx) error {

		if err := store.SetCredential(ctx, tx, store.PrincipalCredential{
			PrincipalID: p.ID, Algo: authn.Algo, Hash: hash,
		}); err != nil {

			return err
		}
		_, err := s.audit.Append(ctx, tx, auditlog.Event{
			ActorID: actor.ID, ActorKind: actor.Kind,
			Action:     auditlog.ActionCredentialSet,
			SubjectRef: "principal/" + p.ID,
			Detail:     map[string]any{"self_service": actor.ID == p.ID},
		})
		return err
	})
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": p.ID, "password_set": true})
}

// SetOperatorRequest is POST /admin/principals/{id}/operator.
type SetOperatorRequest struct {
	Operator bool `json:"operator"`
}

// setOperator sets or clears a person's operator flag (identity.SetOperator).
// Socket-only, like every /admin route.
func (s *Server) setOperator(w http.ResponseWriter, req *http.Request) {

	ctx := req.Context()
	actor, err := s.actor(ctx, req)
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	var body SetOperatorRequest
	if err := decodeBody(req, &body); err != nil {

		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id, err := identity.Canonical(mux.Vars(req)["id"])
	if err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	if err := s.db.Tx(ctx, func(tx bun.Tx) error {

		return s.ident.SetOperator(ctx, tx, actor, id, body.Operator)
	}); err != nil {

		writeErr(w, statusFor(err), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": id, "operator": body.Operator})
}
