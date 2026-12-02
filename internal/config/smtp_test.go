package config

import (
	"strings"
	"testing"
)

func relayOn() Config {

	c := Default()
	c.SMTPRelay.UpstreamHost = "smtp.mailer.example"
	c.SMTPRelay.Image = "127.0.0.1:5000/smtp-relay@sha256:00"
	return c
}

func TestTheRelayIsOffByDefault(t *testing.T) {

	c := Default()
	if c.SMTPRelayEnabled() {

		t.Fatal("the relay is on with no upstream configured")
	}
	if err := c.validateSMTPRelay(); err != nil {

		t.Fatal(err)
	}
}

func TestRelaySettingsThatCouldLeakOrNeverWorkAreRefused(t *testing.T) {

	cases := map[string]struct {
		mut      func(*Config)
		mentions string
	}{
		"no image":          {func(c *Config) { c.SMTPRelay.Image = "" }, "make relay-image"},
		"tag, not digest":   {func(c *Config) { c.SMTPRelay.Image = "smtp-relay:r1" }, "digest"},
		"url as host":       {func(c *Config) { c.SMTPRelay.UpstreamHost = "smtp://x" }, "not a URL"},
		"private upstream":  {func(c *Config) { c.SMTPRelay.UpstreamHost = "10.0.0.5" }, "can never reach"},
		"metadata upstream": {func(c *Config) { c.SMTPRelay.UpstreamHost = "169.254.169.254" }, "can never reach"},
		"plaintext":         {func(c *Config) { c.SMTPRelay.UpstreamTLS = "none" }, "test sinks"},
		"opportunistic tls": {func(c *Config) { c.SMTPRelay.UpstreamTLS = "auto" }, "starttls or implicit"},
		"privileged port":   {func(c *Config) { c.SMTPRelay.ListenPort = 25 }, "above 1024"},
		"ports collide":     {func(c *Config) { c.SMTPRelay.ManagerPort = c.SMTPRelay.ListenPort }, "differ"},
		"zero rate":         {func(c *Config) { c.SMTPRelay.RecipientsPerHour = 0 }, "positive"},
		"creds over plaintext": {func(c *Config) {

			c.SMTPRelay.UpstreamAllowPrivate = true
			c.SMTPRelay.UpstreamTLS = "none"
			c.SMTPRelay.UpstreamUsername = "u"
		}, "without TLS"},
	}
	for name, tc := range cases {

		c := relayOn()
		tc.mut(&c)
		err := c.validateSMTPRelay()
		if err == nil || !strings.Contains(err.Error(), tc.mentions) {

			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.mentions)
		}
	}

	c := relayOn()
	c.SMTPRelay.UpstreamHost, c.SMTPRelay.UpstreamTLS, c.SMTPRelay.UpstreamAllowPrivate = "10.214.0.250", "none", true
	if err := c.validateSMTPRelay(); err != nil {

		t.Errorf("the test-sink setting was refused: %v", err)
	}
}

func TestThePasswordFileDefaultsUnderControl(t *testing.T) {

	c := relayOn()
	if got := c.SMTPPasswordFile(); got != "/srv/citadel/control/smtp-upstream.secret" {

		t.Fatalf("password file = %s", got)
	}
}
