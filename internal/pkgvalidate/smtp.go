package pkgvalidate

import (
	"fmt"
	"strings"
)

// IsSMTPDomainSender reports whether a sender names a whole domain ("@acme.com")
// rather than one mailbox.
func IsSMTPDomainSender(sender string) bool {

	return strings.HasPrefix(sender, "@")
}

// SMTPSenderDomain returns the domain part of a sender, "acme.com" for both
// "noreply@acme.com" and "@acme.com".
func SMTPSenderDomain(sender string) string {

	if i := strings.LastIndexByte(sender, '@'); i >= 0 {

		return sender[i+1:]
	}
	return ""
}

// ValidateSMTPSender applies the rules for an smtp_relay grant subject: one
// sender the platform relay lets the tenant use, either a single mailbox
// ("noreply@acme.com") or a whole domain ("@acme.com").
//
// The local part is deliberately narrower than RFC 5321 allows: lowercase
// letters, digits and ". _ + -", no leading, trailing or doubled dot. A quoted
// or exotic local part is a way to make the relay's comparison and the
// upstream's disagree, and no transactional sender needs one. The domain goes
// through the same rules as an egress host, minus wildcards: a sender on a
// platform domain would let a tenant mail as the platform.
//
// Like ValidateEgressHost, this only rejects what can never be granted. Whether
// a sender is allowed is a Tier-2 human decision.
func ValidateSMTPSender(sender string, p HostPolicy) error {

	if sender == "" {

		return fmt.Errorf("%w: empty sender", ErrSMTPSender)
	}
	if sender != strings.ToLower(sender) {

		return fmt.Errorf("%w: %q must be lowercase", ErrSMTPSender, sender)
	}
	if strings.Count(sender, "@") != 1 {

		return fmt.Errorf("%w: %q must be local@domain or @domain", ErrSMTPSender, sender)
	}
	at := strings.IndexByte(sender, '@')
	local, domain := sender[:at], sender[at+1:]

	if local != "" {

		if err := validateLocalPart(sender, local); err != nil {

			return err
		}
	}
	if strings.Contains(domain, "*") {

		return fmt.Errorf("%w: %q: use @%s for a whole domain, not a wildcard", ErrSMTPSender, sender, strings.TrimPrefix(domain, "*."))
	}
	if err := ValidateEgressHost(domain, p); err != nil {

		return fmt.Errorf("%w: %q: %v", ErrSMTPSender, sender, err)
	}
	return nil
}

func validateLocalPart(sender, local string) error {

	if len(local) > 64 {

		return fmt.Errorf("%w: %q has a local part longer than 64 characters", ErrSMTPSender, sender)
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {

		return fmt.Errorf("%w: %q has a leading, trailing or doubled dot in its local part", ErrSMTPSender, sender)
	}
	for _, r := range local {

		switch {

		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '+', r == '-':
		default:
			return fmt.Errorf("%w: %q contains %q in its local part", ErrSMTPSender, sender, string(r))
		}
	}
	return nil
}

// SMTPSenderAllows reports whether a granted sender admits an address: an exact
// mailbox match, or any mailbox on the domain for an "@domain" grant. The
// address must already be lowercased by the caller. A domain grant does not
// cover subdomains: "@acme.com" does not admit "x@mail.acme.com".
func SMTPSenderAllows(granted, address string) bool {

	if IsSMTPDomainSender(granted) {

		at := strings.LastIndexByte(address, '@')
		return at > 0 && address[at:] == granted
	}
	return address == granted
}
