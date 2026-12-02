package smtpctl

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/citadel-ai-apps/citadel/internal/config"
	"github.com/citadel-ai-apps/citadel/internal/smtprelay"
)

func testController(t *testing.T) *Controller {

	t.Helper()
	cfg := config.Default()
	cfg.PBRoot = t.TempDir()
	cfg.SMTPRelay.UpstreamHost = "smtp.mailer.example"
	cfg.SMTPRelay.Image = "relay@sha256:00"
	c := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
	c.chown = func(string, int, int) error { return nil }
	return c
}

func TestRenderIsDeterministicAndCarriesNoPassword(t *testing.T) {

	c := testController(t)
	c.cfg.SMTPRelay.UpstreamUsername = "relay-user"
	a := []TenantSenders{
		{TenantID: "t-b", IP: "10.214.0.4", Senders: []string{"@b.com", "x@b.com", "@b.com"}, GrantIDs: []string{"g-2", "g-1"}},
		{TenantID: "t-a", IP: "10.214.0.3", Senders: []string{"noreply@a.com"}, GrantIDs: []string{"g-3"}},
		{TenantID: "t-c", IP: "10.214.0.5"}, // no senders: not rendered
	}
	b := []TenantSenders{a[2], a[1], a[0]}

	ra, err := c.RenderBytes(a)
	if err != nil {

		t.Fatal(err)
	}
	rb, _ := c.RenderBytes(b)
	if string(ra) != string(rb) {

		t.Fatal("the same grants rendered differently in another order")
	}
	if strings.Contains(strings.ToLower(string(ra)), "password") {

		t.Fatal("the rendered config carries a password field")
	}
	var rc smtprelay.Config
	if err := json.Unmarshal(ra, &rc); err != nil {

		t.Fatal(err)
	}
	if len(rc.Tenants) != 2 || rc.Tenants[0].TenantID != "t-a" || len(rc.Tenants[1].Senders) != 2 {

		t.Fatalf("tenants = %+v", rc.Tenants)
	}
	if rc.ManagerAllow != "10.214.0.1" || rc.Listen != ":2525" {

		t.Errorf("manager_allow %s, listen %s", rc.ManagerAllow, rc.Listen)
	}
}

func TestAnEditedConfigIsKeptAsEvidenceAndOverwritten(t *testing.T) {

	c := testController(t)
	if err := c.ensureDir(); err != nil {

		t.Fatal(err)
	}
	body, _ := c.RenderBytes([]TenantSenders{{TenantID: "t-a", IP: "10.214.0.3", Senders: []string{"@a.com"}}})
	if res, err := c.write(body); err != nil || !res.Changed || res.Tampered != nil {

		t.Fatalf("first write: %+v %v", res, err)
	}
	if res, _ := c.write(body); res.Changed {

		t.Fatal("an unchanged config was rewritten")
	}

	edited := strings.Replace(string(body), `"@a.com"`, `"@a.com", "@bank.com"`, 1)
	if err := os.Chmod(c.confPath(), 0o600); err != nil {

		t.Fatal(err)
	}
	if err := os.WriteFile(c.confPath(), []byte(edited), 0o600); err != nil {

		t.Fatal(err)
	}
	// A restart forgets the in-memory copy; the reference on disk must do.
	c.lastWritten = nil
	res, err := c.write(body)
	if err != nil || res.Tampered == nil || res.Tampered.EvidencePath == "" {

		t.Fatalf("tamper not detected: %+v %v", res, err)
	}
	ev, _ := os.ReadFile(res.Tampered.EvidencePath)
	if !strings.Contains(string(ev), "@bank.com") {

		t.Error("the evidence is not the edited file")
	}
	now, _ := os.ReadFile(c.confPath())
	if string(now) != string(body) {

		t.Error("the edited config was not regenerated from grants")
	}
}

func TestAWorldReadablePasswordFileIsRefused(t *testing.T) {

	c := testController(t)
	c.cfg.SMTPRelay.UpstreamUsername = "relay-user"
	if err := c.ensureDir(); err != nil {

		t.Fatal(err)
	}
	src := c.cfg.SMTPPasswordFile()
	if err := os.MkdirAll(filepath.Dir(src), 0o700); err != nil {

		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("s3cret\n"), 0o644); err != nil {

		t.Fatal(err)
	}
	if _, err := c.syncPassword(); err == nil {

		t.Fatal("a 0644 password file was accepted")
	}
	if err := os.Chmod(src, 0o600); err != nil {

		t.Fatal(err)
	}
	changed, err := c.syncPassword()
	if err != nil || !changed {

		t.Fatalf("changed=%v err=%v", changed, err)
	}
	fi, err := os.Stat(filepath.Join(c.cfg.SMTPDir(), smtprelay.PasswordName))
	if err != nil || fi.Mode().Perm() != 0o400 {

		t.Fatalf("copied secret: %v %v", fi, err)
	}
	if changed, _ := c.syncPassword(); changed {

		t.Error("an unchanged password reported a change")
	}
}
