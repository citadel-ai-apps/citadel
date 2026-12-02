package pkgvalidate_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/citadel-ai-apps/citadel/internal/pkgvalidate"
)

func TestSMTPSenderRules(t *testing.T) {

	p := pkgvalidate.HostPolicy{PlatformDomains: []string{"apps.localhost"}}

	ok := []string{"noreply@acme.com", "@acme.com", "billing+eu@mail.acme.co.uk", "a.b_c-d@acme.com"}
	for _, s := range ok {

		if err := pkgvalidate.ValidateSMTPSender(s, p); err != nil {

			t.Errorf("%q refused: %v", s, err)
		}
	}

	bad := map[string]string{
		"":                                    "empty",
		"NoReply@acme.com":                    "lowercase",
		"smtp.example.com":                    "local@domain",
		"a@b@acme.com":                        "local@domain",
		"noreply@":                            "empty host",
		"noreply@*.acme.com":                  "wildcard",
		"@*.acme.com":                         "wildcard",
		"noreply@169.254.169.254":             "IP address",
		"admin@apps.localhost":                "platform domain",
		"x@tenant.apps.localhost":             "platform domain",
		"noreply@acme.internal":               "reserved",
		".x@acme.com":                         "dot",
		"x..y@acme.com":                       "dot",
		`"x y"@acme.com`:                      "local part",
		"x%y@acme.com":                        "local part",
		"noreply@acme":                        "fully-qualified",
		strings.Repeat("a", 65) + "@acme.com": "64",
	}
	for s, mentions := range bad {

		err := pkgvalidate.ValidateSMTPSender(s, p)
		if !errors.Is(err, pkgvalidate.ErrSMTPSender) {

			t.Errorf("%q: err = %v, want ErrSMTPSender", s, err)
			continue
		}
		if !strings.Contains(err.Error(), mentions) {

			t.Errorf("%q: %q does not mention %q", s, err, mentions)
		}
	}
}

func TestSMTPSenderAllows(t *testing.T) {

	cases := []struct {
		granted, addr string
		want          bool
	}{
		{"noreply@acme.com", "noreply@acme.com", true},
		{"noreply@acme.com", "billing@acme.com", false},
		{"@acme.com", "billing@acme.com", true},
		{"@acme.com", "x@mail.acme.com", false},
		{"@acme.com", "x@evilacme.com", false},
		{"@acme.com", "@acme.com", false},
		{"noreply@acme.com", "noreply@acme.com.evil.com", false},
	}
	for _, c := range cases {

		if got := pkgvalidate.SMTPSenderAllows(c.granted, c.addr); got != c.want {

			t.Errorf("SMTPSenderAllows(%q, %q) = %v, want %v", c.granted, c.addr, got, c.want)
		}
	}
}

func TestManifestSMTPSendersAreValidated(t *testing.T) {

	withSenders := func(list string) []byte {

		return []byte(strings.Replace(goodManifest, `"version": "1.0.0",`, `"version": "1.0.0", "smtpSenders": [`+list+`],`, 1))
	}

	m, err := pkgvalidate.ParseManifest(withSenders(`"noreply@acme.com", "@acme.org"`), pkgvalidate.Options{})
	if err != nil {

		t.Fatal(err)
	}
	if len(m.SMTPSenders) != 2 {

		t.Fatalf("senders = %v", m.SMTPSenders)
	}

	if _, err := pkgvalidate.ParseManifest(withSenders(`"smtp.acme.com"`), pkgvalidate.Options{}); !errors.Is(err, pkgvalidate.ErrSMTPSender) {

		t.Errorf("non-sender: err = %v, want ErrSMTPSender", err)
	}
	if _, err := pkgvalidate.ParseManifest(withSenders(`"a@acme.com", "a@acme.com"`), pkgvalidate.Options{}); !errors.Is(err, pkgvalidate.ErrManifest) {

		t.Errorf("duplicate: err = %v, want ErrManifest", err)
	}
}
