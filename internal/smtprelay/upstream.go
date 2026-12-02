package smtprelay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"time"
)

// UpstreamError is a reply from the upstream that refused the message.
type UpstreamError struct {
	Code      int
	Msg       string
	Permanent bool
}

func (e *UpstreamError) Error() string { return fmt.Sprintf("upstream %d %s", e.Code, e.Msg) }

// NetSender delivers over net/smtp. Credentials only ever cross a TLS session:
// STARTTLS is required when the mode says so, never opportunistic, and net/smtp's
// PlainAuth refuses a plaintext connection on its own as a second check.
type NetSender struct {
	// DialTimeout bounds the TCP connect. Zero means 20 s.
	DialTimeout time.Duration
	// RootCAs overrides the system pool, for tests.
	RootCAs *x509.CertPool
}

// Send implements Sender.
func (n NetSender) Send(ctx context.Context, up Upstream, password, hostname, from string, rcpts []string, msg []byte) (err error) {

	timeout := n.DialTimeout
	if timeout == 0 {

		timeout = 20 * time.Second
	}
	addr := net.JoinHostPort(up.Host, strconv.Itoa(up.Port))
	tlsConf := &tls.Config{ServerName: up.Host, MinVersion: tls.VersionTLS12, RootCAs: n.RootCAs}

	d := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if up.TLS == TLSImplicit {

		conn, err = (&tls.Dialer{NetDialer: d, Config: tlsConf}).DialContext(ctx, "tcp", addr)

	} else {

		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {

		return fmt.Errorf("dial upstream: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {

		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, up.Host)
	if err != nil {

		conn.Close()
		return wrapUpstream(err)
	}
	defer func() {

		if err != nil {

			_ = c.Close()
		}
	}()

	if err = c.Hello(hostname); err != nil {

		return wrapUpstream(err)
	}
	if up.TLS == TLSStartTLS {

		if ok, _ := c.Extension("STARTTLS"); !ok {

			return errors.New("upstream does not offer STARTTLS; refusing to continue in plaintext")
		}
		if err = c.StartTLS(tlsConf); err != nil {

			return fmt.Errorf("upstream STARTTLS: %w", err)
		}
	}
	if up.Username != "" {

		if err = c.Auth(smtp.PlainAuth("", up.Username, password, up.Host)); err != nil {

			// A credential failure is the platform's problem, not the
			// tenant's: report it as temporary so mail is retried once an
			// operator fixes it.
			return fmt.Errorf("upstream auth: %w", err)
		}
	}
	if err = c.Mail(from); err != nil {

		return wrapUpstream(err)
	}
	for _, r := range rcpts {

		if err = c.Rcpt(r); err != nil {

			return wrapUpstream(err)
		}
	}
	wc, err := c.Data()
	if err != nil {

		return wrapUpstream(err)
	}
	if _, err = wc.Write(msg); err != nil {

		return wrapUpstream(err)
	}
	if err = wc.Close(); err != nil {

		return wrapUpstream(err)
	}
	_ = c.Quit()
	return nil
}

func wrapUpstream(err error) error {

	var te *textproto.Error
	if errors.As(err, &te) {

		return &UpstreamError{Code: te.Code, Msg: te.Msg, Permanent: te.Code >= 500}
	}
	return err
}
