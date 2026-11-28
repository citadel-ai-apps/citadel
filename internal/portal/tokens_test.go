package portal

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/citadel-ai-apps/citadel/internal/auditlog"
	"github.com/citadel-ai-apps/citadel/internal/authn"
	"github.com/citadel-ai-apps/citadel/internal/identity"
	"github.com/citadel-ai-apps/citadel/internal/store"
)

var secretField = regexp.MustCompile(`id="new-token" value="([^"]+)"`)

func ownTokens(t *testing.T, f adminFixture, principal string) []store.APIToken {

	t.Helper()
	rows, err := store.ListTokens(context.Background(), f.db.Reader(), principal)
	if err != nil {

		t.Fatal(err)
	}
	return rows
}

// A person creates their own token: the secret is in the response once, it
// is the token's, and the audit row names the person as actor.
func TestPersonCreatesTheirOwnToken(t *testing.T) {

	f := newAdminFixture(t)
	ctx := context.Background()
	rec := postAs(f, "person:viewer", "/tokens", url.Values{"name": {"Marco laptop"}, "days": {"30"}}, true)
	if rec.Code != http.StatusOK {

		t.Fatalf("create = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {

		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	m := secretField.FindStringSubmatch(rec.Body.String())
	if m == nil {

		t.Fatalf("no secret in the response: %s", rec.Body)
	}
	secret := html.UnescapeString(m[1])

	rows := ownTokens(t, f, "person:viewer")
	if len(rows) != 1 {

		t.Fatalf("tokens = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.Name != "Marco laptop" || row.CreatedBy != "person:viewer" {

		t.Errorf("row = %+v", row)
	}
	id, plain, err := authn.SplitToken(secret)
	if err != nil || id != row.ID || !authn.EqualTokenHash(row.Hash, authn.HashToken(plain)) {

		t.Errorf("the shown secret is not this token's (id %q, err %v)", id, err)
	}
	if d := time.Until(row.ExpiresAt) - 30*24*time.Hour; d > time.Minute || d < -time.Minute {

		t.Errorf("expires %v, want 30 days from now", row.ExpiresAt)
	}

	recs, _ := auditlog.Select(ctx, f.db.Reader(), auditlog.Query{Action: auditlog.ActionTokenCreated})
	if len(recs) != 1 || recs[0].ActorID != "person:viewer" || recs[0].Detail["self_service"] != true {

		t.Fatalf("token_created audit = %+v", recs)
	}
	if strings.Contains(recs[0].Detail["name"].(string)+recs[0].SubjectRef, plain) {

		t.Error("the secret reached the audit row")
	}

	// Shown once: the list page does not carry it.
	if body := getAs(f, "person:viewer", "/tokens").Body.String(); strings.Contains(body, plain) || !strings.Contains(body, "Marco laptop") {

		t.Error("the list page shows the secret, or not the token")
	}
}

func TestTokenLifetimeIsCappedByTokenTTL(t *testing.T) {

	f := newAdminFixture(t)
	maxDays := int(f.srv.cfg.TokenTTL.D() / (24 * time.Hour))
	for _, days := range []string{"0", "-1", "abc", "1.5", "100000"} {

		rec := postAs(f, "person:viewer", "/tokens", url.Values{"name": {"x"}, "days": {days}}, true)
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {

			t.Errorf("days=%s: %d %s, want a redirect with an error", days, rec.Code, rec.Header().Get("Location"))
		}
	}
	if n := len(ownTokens(t, f, "person:viewer")); n != 0 {

		t.Fatalf("out-of-range lifetimes created %d tokens", n)
	}
	// Blank means the cap.
	if rec := postAs(f, "person:viewer", "/tokens", url.Values{"name": {"x"}}, true); rec.Code != http.StatusOK {

		t.Fatalf("blank days = %d", rec.Code)
	}
	rows := ownTokens(t, f, "person:viewer")
	if len(rows) != 1 {

		t.Fatalf("tokens = %d", len(rows))
	}
	if d := time.Until(rows[0].ExpiresAt) - time.Duration(maxDays)*24*time.Hour; d > time.Minute || d < -time.Minute {

		t.Errorf("blank lifetime expires %v, want %d days", rows[0].ExpiresAt, maxDays)
	}
}

func TestTokenNeedsAName(t *testing.T) {

	f := newAdminFixture(t)
	for _, name := range []string{"", "   ", strings.Repeat("a", 81), "two\nlines", "line\u2028separator"} {

		rec := postAs(f, "person:viewer", "/tokens", url.Values{"name": {name}}, true)
		if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {

			t.Errorf("name %q: %d, want a redirect with an error", name, rec.Code)
		}
	}
	if n := len(ownTokens(t, f, "person:viewer")); n != 0 {

		t.Fatalf("bad names created %d tokens", n)
	}
	// The longest name of the characters JSON escapes widest still fits the
	// audit detail.
	if rec := postAs(f, "person:viewer", "/tokens", url.Values{"name": {strings.Repeat("<", 80)}}, true); rec.Code != http.StatusOK {

		t.Errorf("80 x '<' = %d %s, want 200", rec.Code, rec.Header().Get("Location"))
	}
}

// The shared platform login cannot hold a token, so it has no page either.
func TestPlatformHasNoTokenPage(t *testing.T) {

	f := newAdminFixture(t)
	if rec := getAs(f, identity.PlatformPrincipal, "/tokens"); rec.Code != http.StatusForbidden {

		t.Errorf("platform GET /tokens = %d, want 403", rec.Code)
	}
	if rec := postAs(f, identity.PlatformPrincipal, "/tokens", url.Values{"name": {"x"}}, true); rec.Code != http.StatusForbidden {

		t.Errorf("platform POST /tokens = %d, want 403", rec.Code)
	}
	if n := len(ownTokens(t, f, "")); n != 0 {

		t.Errorf("platform created %d tokens", n)
	}
	if body := getAs(f, identity.PlatformPrincipal, "/").Body.String(); strings.Contains(body, `href="/tokens"`) {

		t.Error("platform nav links to /tokens")
	}
}

func insertToken(t *testing.T, f adminFixture, id, principal, name string) {

	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := f.db.Tx(ctx, func(tx bun.Tx) error {

		return store.InsertToken(ctx, tx, store.APIToken{
			ID: id, PrincipalID: principal, Name: name, Hash: "h-" + id,
			CreatedBy: identity.PlatformPrincipal, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
	}); err != nil {

		t.Fatal(err)
	}
}

// A person sees and revokes only their own tokens; someone else's reads as
// unknown and is left alone.
func TestPersonRevokesOnlyTheirOwnToken(t *testing.T) {

	f := newAdminFixture(t)
	ctx := context.Background()
	insertToken(t, f, "tk-mine", "person:viewer", "mine-from-operator")
	insertToken(t, f, "tk-theirs", "person:owner", "theirs-label")

	body := getAs(f, "person:viewer", "/tokens").Body.String()
	if !strings.Contains(body, "mine-from-operator") || strings.Contains(body, "theirs-label") {

		t.Errorf("list shows the wrong tokens")
	}

	rec := postAs(f, "person:viewer", "/tokens/tk-theirs/revoke", nil, true)
	if !strings.Contains(rec.Header().Get("Location"), "err=") {

		t.Errorf("revoking another's token = %s, want an error", rec.Header().Get("Location"))
	}
	if row, _ := store.TokenByID(ctx, f.db.Reader(), "tk-theirs"); row.RevokedAt != nil {

		t.Fatal("another person's token was revoked")
	}

	rec = postAs(f, "person:viewer", "/tokens/tk-mine/revoke", nil, true)
	if !strings.Contains(rec.Header().Get("Location"), "ok=") {

		t.Fatalf("revoking own token = %s", rec.Header().Get("Location"))
	}
	row, _ := store.TokenByID(ctx, f.db.Reader(), "tk-mine")
	if row.RevokedAt == nil || row.RevokedBy != "person:viewer" {

		t.Errorf("own token not revoked: %+v", row)
	}
	recs, _ := auditlog.Select(ctx, f.db.Reader(), auditlog.Query{Action: auditlog.ActionTokenRevoked})
	if len(recs) != 1 || recs[0].ActorID != "person:viewer" || recs[0].SubjectRef != "api_token/tk-mine" {

		t.Errorf("token_revoked audit = %+v", recs)
	}

	// Revoked once is revoked: the second try is an error, not a new row.
	rec = postAs(f, "person:viewer", "/tokens/tk-mine/revoke", nil, true)
	if !strings.Contains(rec.Header().Get("Location"), "err=") {

		t.Errorf("second revoke = %s, want an error", rec.Header().Get("Location"))
	}
}

func TestTokenFormsNeedTheCSRFToken(t *testing.T) {

	f := newAdminFixture(t)
	insertToken(t, f, "tk-mine", "person:viewer", "mine")
	for _, path := range []string{"/tokens", "/tokens/tk-mine/revoke"} {

		if rec := postAs(f, "person:viewer", path, url.Values{"name": {"x"}}, false); rec.Code != http.StatusForbidden {

			t.Errorf("%s without csrf = %d, want 403", path, rec.Code)
		}
	}
	if n := len(ownTokens(t, f, "person:viewer")); n != 1 {

		t.Errorf("tokens = %d, want 1", n)
	}
}
